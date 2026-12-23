package client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	quic "github.com/curlpro/curlpro/third_party/uquic"
	utls "github.com/curlpro/curlpro/third_party/utls"

	"github.com/curlpro/curlpro/internal/h3"
	"github.com/curlpro/curlpro/internal/profile"
)

// The HTTP/3 path stands apart: it is a separate transport over UDP, not one
// more ALPN option on TCP. On top of that the vendored h3 package is built on
// net/http while the rest of the client is on fhttp: their types are
// incompatible, so requests and responses are converted explicitly.

type h3Transport struct {
	once sync.Once
	tr   *h3.Transport
	err  error

	// udp holds the QUIC transports created in Dial. A hand-built quic.Transport
	// is not considered single-use: closing a connection does not stop it, and
	// h3.Transport knows nothing about it. Without tracking, every session left
	// behind a UDP socket and two goroutines.
	udp udpTransports

	// conns describes the connections Dial opened, for the responses'
	// ConnInfo (h3conns.go).
	conns h3Conns
}

type udpTransports struct {
	mu   sync.Mutex
	list []*quic.Transport
}

func (u *udpTransports) add(t *quic.Transport) {
	u.mu.Lock()
	u.list = append(u.list, t)
	u.mu.Unlock()
}

func (u *udpTransports) closeAll() {
	u.mu.Lock()
	list := u.list
	u.list = nil
	u.mu.Unlock()
	for _, t := range list {
		_ = t.Close()
	}
}

func (s *Session) http3() (*h3.Transport, error) {
	s.h3.once.Do(func() {
		s.h3.tr, s.h3.err = buildH3Transport(s.profile, s.opts, &s.h3.udp, s.roots, s.clientCerts, s.dns.resolver, nil,
			s.h3ECH, &s.h3.conns)
	})
	if s.h3.tr == nil && s.h3.err == nil {
		// once already ran in closeH3: the transport was never created and never will be.
		return nil, errSessionClosed
	}
	return s.h3.tr, s.h3.err
}

// h3Dial is how a QUIC connection is opened for an HTTP/3 transport: the
// signature h3.Transport.Dial has, named so that a second way of opening one
// can be passed in (proxyh3.go, where the "socket" is a tunnel).
type h3Dial func(ctx context.Context, addr string, cfg *utls.Config, qcfg *quic.Config) (*quic.Conn, error)

// h3ECHFor names the ECH configuration list a QUIC connection to addr takes,
// and how the inner hello is built; nil for none.
type h3ECHFor func(ctx context.Context, addr string) ([]byte, utls.ECHInnerStyle)

// buildH3Transport assembles the transport from the profile.
//
// dial nil is the direct path, a UDP socket of our own. A MASQUE proxy passes
// its own and everything else about the transport stays the profile's — which
// is the point: the connection to the target is the browser's whether it
// travels over a socket or inside somebody else's QUIC connection.
//
// echFor, on the direct path, gives a connection the origin's ECH
// configuration: Chrome and Firefox encrypt the QUIC ClientHello as they do the
// TCP one. A rejection with retry configurations is retried once with them, or
// without ECH when there are none, as on TCP.
func buildH3Transport(p *profile.Profile, opts Options, udp *udpTransports,
	roots *x509.CertPool, certs []utls.Certificate, resolver *net.Resolver, dial h3Dial, echFor h3ECHFor,
	conns *h3Conns) (*h3.Transport, error) {
	if !p.HTTP3.Enabled() {
		return nil, capabilityErr("profile %q has no http3 section, so it cannot speak HTTP/3", p.Name)
	}

	requireECH := p.TLS.ECHMode == "hard"
	if requireECH && (dial != nil || echFor == nil) {
		return nil, configErr("required ECH is unavailable on this HTTP/3 route")
	}

	// Settings 0x06 and 0x33 are set through transport fields rather than
	// directly — that is how upstream works, and going around it means diverging.
	var maxFieldSection uint64
	datagrams := false
	extra := make(map[uint64]uint64, len(p.HTTP3.Settings))
	for _, st := range p.HTTP3.Settings {
		switch st.ID {
		case 0x06:
			maxFieldSection = st.Value
		case 0x33:
			datagrams = st.Value != 0
		default:
			extra[st.ID] = st.Value
		}
	}

	return &h3.Transport{
		// The session's CA and client certificate apply here as on TCP: a
		// stand with its own CA used to fail QUIC every time and fall back.
		TLSClientConfig: &utls.Config{InsecureSkipVerify: opts.InsecureSkipVerify,
			RootCAs: roots, Certificates: certs},
		QUICConfig: &quic.Config{
			EnableDatagrams: datagrams,
			// The handshake limit is explicit: during an Alt-Svc upgrade a failed QUIC
			// attempt is paid out of the request budget, and without a bound the
			// fallback to TCP would inherit an already spent deadline.
			HandshakeIdleTimeout: 3 * time.Second,
		},
		EnableDatagrams:        datagrams,
		MaxResponseHeaderBytes: int(maxFieldSection),
		AdditionalSettings:     extra,
		// Decompression is ours (sendH3), and the transport need not interfere.
		// Without this flag it looked for Accept-Encoding under the canonical key,
		// missed the profile's lowercase key and appended a second accept-encoding:
		// gzip at the tail — a duplicate the oracles do not show.
		DisableCompression: true,
		Fingerprint: &h3.Fingerprint{
			SettingsOrder:   p.HTTP3.SettingsOrder,
			SendGreaseFrame: p.HTTP3.SendsGreaseFrame(),
			PriorityParam:   p.HTTP3.PriorityParamValue(),
		},
		// Retries are the session's business: two independent mechanisms would
		// double the declared number of requests and ignore the shared budget.
		DisableInternalRetry: true,
		Dial: dialOr(dial, func(ctx context.Context, addr string, cfg *utls.Config, qcfg *quic.Config) (*quic.Conn, error) {
			// The spec is rebuilt for every connection: extensions are shuffled and
			// GREASE values are drawn anew.
			started := time.Now()
			spec, err := quicSpec(p)
			if err != nil {
				return nil, err
			}
			// resolve= and ip_version= bind QUIC as they bind TCP: a host pinned
			// to a staging address that advertised h3 used to be reached at its
			// DNS address instead.
			network := "udp"
			switch opts.IPVersion {
			case "4":
				network = "udp4"
			case "6":
				network = "udp6"
			}
			target := resolveAddr(opts.Resolve, addr)
			var ua net.Addr
			// open is the socket a connection runs on: the system's, or the
			// caller's (Options.DialUDP), which names the peer as well.
			open := func() (net.PacketConn, error) {
				if opts.DialUDP != nil {
					pc, peer, err := opts.DialUDP(ctx, target, opts.LocalAddress)
					if err == nil {
						ua = peer
					}
					return pc, err
				}
				return net.ListenUDP(network, localUDP(opts.LocalAddress))
			}
			udpConn, err := open()
			if err != nil {
				return nil, inPhase(PhaseConnect, err)
			}
			if opts.DialUDP == nil {
				r, err := resolveUDP(ctx, resolver, network, target)
				if err != nil {
					udpConn.Close()
					return nil, inPhase(PhaseConnect, err)
				}
				ua = r
			}
			resolved := time.Now()
			ut := &quic.UTransport{
				Transport: &quic.Transport{Conn: udpConn},
				QUICSpec:  spec,
			}
			if echFor != nil {
				if list, style := echFor(ctx, addr); list != nil {
					cfg = cfg.Clone()
					cfg.EncryptedClientHelloConfigList = list
					cfg.ECHInner = style
				}
			}
			if requireECH && len(cfg.EncryptedClientHelloConfigList) == 0 {
				udpConn.Close()
				return nil, configErr("ECH is required but no HTTP/3 ECH configuration is available")
			}
			conn, err := ut.DialEarly(ctx, ua, cfg, qcfg)
			var rej *utls.ECHRejectionError
			if err != nil && cfg.EncryptedClientHelloConfigList != nil && errors.As(err, &rej) &&
				(!requireECH || len(rej.RetryConfigList) > 0) {
				// As on TCP (tls_stream_attempt.cc): once more, with the retry
				// configurations or without ECH. A fresh spec: the first one
				// was consumed by the attempt.
				if spec, err = quicSpec(p); err != nil {
					_ = ut.Close()
					udpConn.Close()
					return nil, err
				}
				ut.QUICSpec = spec
				cfg = cfg.Clone()
				cfg.EncryptedClientHelloConfigList = rej.RetryConfigList
				conn, err = ut.DialEarly(ctx, ua, cfg, qcfg)
			}
			var hsTimeout *quic.HandshakeTimeoutError
			var idle *quic.IdleTimeoutError
			if !requireECH && err != nil && cfg.EncryptedClientHelloConfigList != nil && ctx.Err() == nil &&
				(errors.As(err, &hsTimeout) || errors.As(err, &idle)) {
				// A handshake with ECH that heard nothing back: the network may
				// drop ECH (Russia's does, to Cloudflare's public name) or UDP
				// altogether. Once more without ECH tells the two apart: only
				// when that one comes up is the public name marked (dns.go),
				// as on TCP.
				// From a socket of its own: a middlebox that dropped the
				// hello may hold that port pair a while longer (seen on the
				// stand's network, 2026-10-29).
				list := cfg.EncryptedClientHelloConfigList
				_ = ut.Close()
				udpConn.Close()
				if spec, err = quicSpec(p); err != nil {
					return nil, err
				}
				if udpConn, err = open(); err != nil {
					return nil, err
				}
				ut = &quic.UTransport{Transport: &quic.Transport{Conn: udpConn}, QUICSpec: spec}
				cfg = cfg.Clone()
				cfg.EncryptedClientHelloConfigList = nil
				if conn, err = ut.DialEarly(ctx, ua, cfg, qcfg); err == nil {
					markECHBroken(list)
				}
			}
			if err != nil {
				_ = ut.Close()
				udpConn.Close()
				// QUIC has no connection before its handshake: the first
				// packet out is the ClientHello, and what fails is that.
				return nil, inPhase(PhaseTLS, err)
			}
			udp.add(ut.Transport)
			serverName := cfg.ServerName
			if serverName == "" {
				serverName, _, _ = net.SplitHostPort(addr)
			}
			conns.opened(conn, p, serverName, shownLocal(network, udpConn, ua), resolved, started, resolved)
			return conn, nil
		}),
	}, nil
}

// dialOr picks the caller's dial over the default one.
func dialOr(given, fallback h3Dial) h3Dial {
	if given != nil {
		return given
	}
	return fallback
}

// explainH3Error turns low-level errors into readable ones.
//
// QPACK gets its own wording. The profile advertises a non-zero dynamic-table
// capacity (SETTINGS 0x01), as Chrome does, so the server is entitled to encode
// headers against the table; decoding it is ours (internal/qpack), and an error
// mentioning the Required Insert Count means the encoder stream and the header
// block disagree. The bare message names neither the table nor the consequence —
// that the response headers cannot be reconstructed at all.
func explainH3Error(err error, profileName string) error {
	if strings.Contains(err.Error(), "Required Insert Count") {
		return fmt.Errorf("h3: QPACK decoding failed on a dynamic-table reference, "+
			"so the response headers cannot be reconstructed.\n"+
			"Profile %q advertises a non-zero table capacity (SETTINGS 0x01) exactly as Chrome "+
			"does, which lets the server encode against the table; here its encoder stream and "+
			"the header block disagree.\n"+
			"If it repeats against one host, a delta profile with "+
			"\"http3\": {\"settings\": [{\"id\": 1, \"value\": 0}]} turns the table off — "+
			"at the cost of a fingerprint mismatch in the very first SETTINGS field.\n"+
			"Underlying error: %w", profileName, err)
	}
	return fmt.Errorf("h3: %w", err)
}

// quicSpec assembles the QUIC spec: the uquic parrot plus the profile's
// transport parameter edits.
func quicSpec(p *profile.Profile) (*quic.QUICSpec, error) {
	id, err := parrotID(p.QUIC.Parrot)
	if err != nil {
		return nil, err
	}
	spec, err := quic.QUICID2Spec(id)
	if err != nil {
		return nil, fmt.Errorf("QUIC parrot %q: %w", p.QUIC.Parrot, err)
	}
	if p.QUIC.RawClientHello != "" {
		// The capture's hello in place of the parrot's: its extensions and
		// transport parameters as captured, the shuffle as the profile says.
		chs, err := profile.QUICHelloFromRaw(p.QUIC.RawClientHello)
		if err != nil {
			return nil, err
		}
		if p.TLS.PermuteExtensions != nil && *p.TLS.PermuteExtensions {
			chs.Extensions = utls.ShuffleChromeTLSExtensions(chs.Extensions)
		}
		spec.ClientHelloSpec = chs
		return &spec, nil
	}
	if spec.ClientHelloSpec != nil {
		q := p.QUIC
		if err := profile.ApplyQUIC(spec.ClientHelloSpec, &q); err != nil {
			return nil, err
		}
		if err := applyQUICTLS(spec.ClientHelloSpec, p); err != nil {
			return nil, err
		}
	}
	return &spec, nil
}

// applyQUICTLS brings the parrot's ClientHello up to the profile.
//
// The uquic parrot describes Chrome 146, and exactly one extension separates it
// from Chrome 152 — trust_anchors: a cmd/quiccapture measurement gave Chrome 152
// the set 0,10,13,16,27,43,45,51,57,17613,51764,65037, the parrot the same minus 51764.
// Signature algorithms must not be touched here: in QUIC Chrome sends its own
// list of nine entries, without GREASE and without 0x0904 — and it matched the parrot.
//
// The browser shuffles the extension order in QUIC too: three captures gave
// three different permutations of one set. A constant order would be a tell.
func applyQUICTLS(chs *utls.ClientHelloSpec, p *profile.Profile) error {
	if ids := p.TLS.TrustAnchors; len(ids) > 0 {
		ext, err := profile.BuildTrustAnchors(ids)
		if err != nil {
			return err
		}
		replaced := false
		for i, e := range chs.Extensions {
			if g, ok := e.(*utls.GenericExtension); ok && g.Id == profile.TrustAnchorsID {
				chs.Extensions[i] = ext
				replaced = true
				break
			}
		}
		if !replaced {
			chs.Extensions = append(chs.Extensions, ext)
		}
	}
	if p.TLS.PermuteExtensions == nil || *p.TLS.PermuteExtensions {
		chs.Extensions = utls.ShuffleChromeTLSExtensions(chs.Extensions)
	}
	return nil
}

func parrotID(name string) (quic.QUICID, error) {
	switch name {
	case "", "chrome146":
		return quic.QUICChrome_146, nil
	case "chrome115":
		return quic.QUICChrome_115, nil
	case "firefox116":
		return quic.QUICFirefox_116A, nil
	default:
		return quic.QUICID{}, fmt.Errorf("unknown QUIC parrot %q "+
			"(available: chrome146, chrome115, firefox116)", name)
	}
}

// sendH3 performs one HTTP/3 request. The response body stays open.
//
// The context comes from the caller: that way the timeout applies here as well,
// and the body supports BodyFile just like on the ordinary path.
func (s *Session) sendH3(ctx context.Context, r *Request, u *url.URL, proxy string) (*nethttp.Response, error) {
	tr, err := s.http3Via(proxy)
	if err != nil {
		return nil, err
	}

	method := r.Method
	if method == "" {
		method = nethttp.MethodGet
	}
	if log := r.interim; log != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
				log.add(code, h)
				return nil
			},
		})
	}
	body, size, err := requestBody(r)
	if err != nil {
		return nil, err
	}
	req, err := nethttp.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		if c, ok := body.(io.Closer); ok {
			c.Close()
		}
		return nil, err
	}
	if r.TargetRaw != "" {
		rawTarget(req.URL, r.TargetRaw)
	} else {
		setTarget(req.URL, req.URL)
	}
	if size >= 0 {
		req.ContentLength = size
	}
	// A streamed body's trailers: the h3 client sends what the map holds when
	// the body ends (send() has made the map).
	if r.BodyStream != nil && r.BodyTrailer != nil {
		req.Trailer = nethttp.Header(r.BodyTrailer)
	}
	s.applyH3Headers(req, r, u)

	resp, err := tr.RoundTrip(req)
	if err != nil {
		// A failure of the dial carries its phase already; the rest came
		// once the connection was up.
		return nil, inPhase(PhaseResponse, explainH3Error(err, s.profile.Name))
	}
	// The same gate as on TCP: a response to a request made without
	// credentials sets nothing (0.10.1), and the family's SameSite rules
	// decide what is kept. After an Alt-Svc upgrade that fix used to be lost.
	if s.useCookies(r) && s.includesCredentials(r, u) {
		s.storeCookies(r, u, s.acceptCookies(toFhttpCookies(resp.Cookies())))
	}

	// Unlike fhttp, net/http decompresses gzip only, and only when it set
	// Accept-Encoding itself. The profile also advertises br and zstd, so on
	// this path the decompression is ours. HEAD is left alone: its body is
	// empty by definition, and Content-Encoding describes what a GET would get.
	if ce := resp.Header.Get("Content-Encoding"); !resp.Uncompressed && ce != "" && method != nethttp.MethodHead &&
		s.decompress(r) {
		body, err := decompress(resp.Body, ce)
		if err != nil {
			return nil, err
		}
		resp.Body = body
		resp.Uncompressed = true
	}
	return resp, nil
}

// applyH3Headers writes the headers into a net/http request together with the
// vendored package's service keys.
//
// The assembly is shared with HTTP/1.1 and HTTP/2 (buildHeaders): while a copy
// of the rules lived here, the HTTP/3 path silently lost SuppressHeaders and the
// cookie slot. h1Order is not passed — HTTP/3 sends no Host or Connection.
func (s *Session) applyH3Headers(req *nethttp.Request, r *Request, u *url.URL) {
	if len(r.HeadersRaw) > 0 {
		req.Header[h3.HeaderOrderKey] = rawHeaderSet(req.Header, r.HeadersRaw, req.Host, false)
		pseudo := s.profile.HTTP3.PseudoOrder
		if len(pseudo) == 0 {
			pseudo = s.profile.HTTP2.PseudoOrder
		}
		if len(pseudo) > 0 {
			req.Header[h3.PseudoHeaderOrderKey] = pseudo
		}
		return
	}
	tpl := s.templateAt(r, u)
	built := s.buildHeadersWith(r, u, req.Host, nil, tpl)
	s.noteMode(r)
	s.noiseNetworkHints(built, u, tpl.renderer())
	s.farbleAcceptLanguage(built, r, u)

	for _, h := range built {
		// A direct write instead of Set: that one canonicalises the name, while the
		// order and case come from the profile. On the wire the names go lowercase
		// anyway — request_writer converts them.
		req.Header[h.Key] = []string{h.Value}
	}
	suppressDefaultUA(req.Header, built, false)
	want := s.wantOrder(r, nil, tpl)
	if s.laysOutPage(r, tpl) {
		want = s.pageOrder(r, built, want)
		built = reorder(built, want, tpl.anchor)
	}
	req.Header[h3.HeaderOrderKey] = wireOrder(built, want, nil, tpl.anchor)

	pseudo := s.profile.HTTP3.PseudoOrder
	if len(pseudo) == 0 {
		pseudo = s.profile.HTTP2.PseudoOrder
	}
	if len(pseudo) > 0 {
		req.Header[h3.PseudoHeaderOrderKey] = pseudo
	}
}

// closeH3 closes the HTTP/3 transport and the UDP transports of its connections.
//
// once is "used up" here on purpose: if the transport was never created, there
// is no point creating it after the session closed, and a concurrent first
// request gets errSessionClosed from http3() instead of racing for the tr field.
func (s *Session) closeH3() {
	s.h3.once.Do(func() {})
	if s.h3.tr != nil {
		_ = s.h3.tr.Close()
	}
	s.h3.udp.closeAll()
}
