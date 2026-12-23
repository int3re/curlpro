package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/curlpro/curlpro/internal/profile"
	utls "github.com/curlpro/curlpro/third_party/utls"
)

func (s *Session) dial(ctx context.Context, u *url.URL, ds dialSpec) (*conn, error) {
	return s.dialWith(ctx, u, ds, nil)
}

// dialWith is dial with a question put to a burst's spare: asked once the
// server has chosen HTTP/2 and before the preface, a true answer closes the
// connection there — the way Chrome closes the spares of a race it lost.
func (s *Session) dialWith(ctx context.Context, u *url.URL, ds dialSpec, spare func() bool) (*conn, error) {
	// The connect limit covers both TCP and the TLS handshake: for the caller
	// this is one phase, "no connection yet", and splitting it serves nobody.
	dialCtx, done := s.connectContext(ctx)
	defer done()

	// Real ECH where the origin publishes a configuration and the browser
	// would use it (dns.go): asked before the TCP connection, as Chrome asks
	// for the record beside the address and reads it at the TLS handshake.
	ech := s.echConfig(dialCtx, u, ds)
	if !ds.plain && s.profile.TLS.ECHMode == "hard" && len(ech) == 0 {
		return nil, configErr("ECH is required by the imported profile, but no ECH configuration is available")
	}
	var raw net.Conn
	var uconn *utls.UConn
	var connectTook, tlsTook time.Duration
	// The address lookup inside the dial, timed by net's own hooks (with a
	// proxy, the lookup of the proxy's name).
	var dnsMu sync.Mutex
	var dnsAt time.Time
	var dnsTook time.Duration
	traced := httptrace.WithClientTrace(dialCtx, &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsMu.Lock(); dnsAt = time.Now(); dnsMu.Unlock() },
		DNSDone: func(httptrace.DNSDoneInfo) {
			dnsMu.Lock()
			dnsTook += time.Since(dnsAt)
			dnsMu.Unlock()
		},
	})
	for attempt := 0; ; attempt++ {
		var err error
		dialed := time.Now()
		raw, err = s.dialRaw(traced, ds.addr, ds.proxy, ds.local)
		if err != nil {
			return nil, inPhase(PhaseConnect, err)
		}
		connectTook = time.Since(dialed)

		// Cleartext: no ClientHello, so no TLS fingerprint — but the HTTP/1.1 half
		// of the profile still applies, and that is the half a plain-HTTP server
		// can see. The header order and case come from the profile exactly as they
		// do over TLS, because the connection is an ordinary h1 connection from
		// here on.
		if ds.plain {
			c := newH1Conn(raw, ds)
			c.noteDial(raw, nil, false, connectTook, 0, nil)
			c.info.DNSMS = millis(dnsTook)
			c.info.ResolvedBy = s.resolvedBy(ds.addr, ds.proxy)
			return c, nil
		}
		hsCtx, hsDone := dialCtx, context.CancelFunc(func() {})
		if ech != nil {
			hsCtx, hsDone = context.WithTimeout(dialCtx, echHandshakeWait)
		}
		shaking := time.Now()
		notePhase(dialCtx, PhaseTLS)
		uconn, err = s.handshakeTLS(hsCtx, raw, u, ds, ech)
		tlsTook = time.Since(shaking)
		hsDone()
		if err == nil {
			break
		}
		raw.Close()
		// The server could not decrypt the hello and answered as its public
		// name with retry configurations: Chrome connects once more with them,
		// or with ECH off when there are none (tls_stream_attempt.cc).
		var rej *utls.ECHRejectionError
		if ech != nil && attempt == 0 && errors.As(err, &rej) {
			if s.profile.TLS.ECHMode == "hard" && len(rej.RetryConfigList) == 0 {
				return nil, err
			}
			ech = nil
			if len(rej.RetryConfigList) > 0 {
				ech = rej.RetryConfigList
			}
			continue
		}
		// The network dropped the hello with ECH — as Russia's does to every
		// Cloudflare site — and Chrome would fail here. The connection is made
		// once more without ECH, as 0.17 made it, and the public name is
		// marked so the process's next connections do not try again (dns.go).
		if ech != nil && attempt == 0 && s.profile.TLS.ECHMode != "hard" && echDropped(err, dialCtx) {
			markECHBroken(ech)
			ech = nil
			continue
		}
		return nil, inPhase(PhaseTLS, err)
	}

	// The protocol was chosen by the server. An empty ALPN means HTTP/1.1 — that
	// is how browser profiles that do not offer h2 behave.
	state := uconn.ConnectionState()
	if s.profile.TLS.ECHMode == "hard" && !state.ECHAccepted {
		uconn.Close()
		return nil, inPhase(PhaseTLS, errors.New("required ECH was not accepted"))
	}
	verified := !s.opts.InsecureSkipVerify
	switch proto := state.NegotiatedProtocol; proto {
	case "h2":
		if spare != nil && spare() {
			uconn.Close()
			return nil, errSpare
		}
		cc, err := s.transport().NewClientConn(uconn)
		if err != nil {
			uconn.Close()
			return nil, inPhase(PhaseConnect, fmt.Errorf("h2: %w", err))
		}
		c := newH2Conn(cc, ds)
		c.notePeer(raw, state, ds.proxy == "" && !s.opts.InsecureSkipVerify)
		c.noteDial(raw, &state, verified, connectTook, tlsTook, sentHello(uconn))
		c.info.DNSMS = millis(dnsTook)
		c.info.ResolvedBy = s.resolvedBy(ds.addr, ds.proxy)
		return c, nil
	case "http/1.1", "":
		c := newH1Conn(uconn, ds)
		c.noteDial(raw, &state, verified, connectTook, tlsTook, sentHello(uconn))
		c.info.DNSMS = millis(dnsTook)
		c.info.ResolvedBy = s.resolvedBy(ds.addr, ds.proxy)
		return c, nil
	default:
		uconn.Close()
		return nil, fmt.Errorf("server negotiated %q, which is not supported", proto)
	}
}

// handshakeTLS runs the profile's TLS handshake on a fresh connection, with
// real ECH when ech holds a configuration list.
func (s *Session) handshakeTLS(dialCtx context.Context, raw net.Conn, u *url.URL, ds dialSpec, ech []byte) (*utls.UConn, error) {
	// The spec is built per connection: ShuffleChromeTLSExtensions mutates the
	// slice in place, so reusing it would freeze the order.
	spec, err := profile.BuildSpec(s.profile)
	if err != nil {
		return nil, err
	}
	// The resuming ClientHello is a different message from the first one, and
	// no profile describes it: a browser's very first hello has nothing to
	// resume with, so a capture never contains pre_shared_key. The extension is
	// appended here, last, exactly where a browser puts it. With OmitEmptyPsk
	// it stays off the wire until a ticket exists, so the first handshake is
	// byte-for-byte what it was.
	// With ECH Chrome carries the PSK inside the inner hello alone, its binder
	// over the inner hello; the patched uTLS does the same for the BoringSSL
	// style (u_ech_curlpro.go). NSS puts a stand-in PSK in the outer hello,
	// which is not reproduced, so a Firefox connection with ECH does not resume.
	resume := s.opts.Resume && (ech == nil || s.echInner == utls.ECHInnerBoringSSL)
	if resume {
		spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})
		// Firefox's resuming hello has no session_ticket extension: NSS offers
		// the TLS 1.2 ticket slot only when it holds no TLS 1.3 ticket. Chrome
		// keeps it. The profile says which, and the cache says whether this
		// connection will resume at all — the first hello must stay as captured.
		if s.profile.TLS.ResumeOmitsSessionTicket != nil && *s.profile.TLS.ResumeOmitsSessionTicket && s.hasTicket(ds, u.Hostname()) {
			dropSessionTicket(spec)
		}
	}
	// Firefox's hello for a request it sends again, after the connection it
	// went out on died, offers no certificate compression (its socket is
	// flagged IS_RETRY). The first hello and every other stay as captured.
	if t := s.profile.TLS.RetryOmitsCertCompression; t != nil && *t && resent(dialCtx) {
		dropCertCompression(spec)
	}

	// ALPN lives inside the spec, and ApplyPreset overrides Config.NextProtos.
	// So restricting the protocol means editing the extension, not the config.
	// The fingerprint changes legitimately: a browser without h2 looks like this.
	//
	// The flag comes from dialSpec rather than from the session options: it is
	// part of the pool key, so a WebSocket h1 connection cannot replace the h2 one.
	if ds.forceHTTP1 {
		if !setALPN(spec, []string{"http/1.1"}) {
			return nil, capabilityErr("force_http1: profile %q has no ALPN extension to restrict", s.profile.Name)
		}
	}
	switch ds.alpn {
	case "":
	case "-":
		dropALPN(spec)
	default:
		if !setALPN(spec, strings.Split(ds.alpn, ",")) {
			return nil, capabilityErr("alpn: profile %q has no ALPN extension to set", s.profile.Name)
		}
	}
	if s.opts.DisablePostQuantum {
		dropPostQuantum(spec)
	}
	if s.opts.ForceMLKEM {
		forceMLKEM(spec)
	}

	cfg := &utls.Config{
		MinVersion:         s.profile.TLS.MinVersion,
		MaxVersion:         s.profile.TLS.MaxVersion,
		ServerName:         u.Hostname(),
		InsecureSkipVerify: s.opts.InsecureSkipVerify,
		RootCAs:            s.roots,
		Certificates:       s.clientCerts,
		// Profiles captured on a resumed connection contain pre_shared_key.
		// On a first connection there is no ticket yet, and uTLS refuses by
		// default to send an empty extension. A browser in that situation simply
		// does not send it — OmitEmptyPsk reproduces exactly that.
		OmitEmptyPsk: true,
	}
	if resume {
		// One cache per session: tickets belong to the identity, and sharing
		// them between sessions would let two identities be linked by the very
		// mechanism meant to make each look like a returning browser — unless
		// the caller names one identity's group (Options.TicketCache). The
		// connection sees the part of it for its own site and credentials
		// kind, as the browser's does (tickets.go).
		cfg.ClientSessionCache = s.ticketsFor(ds)
	} else {
		cfg.SessionTicketsDisabled = true
	}
	if len(s.alpn) > 0 {
		cfg.NextProtos = s.alpn
	}
	if ech != nil {
		// uTLS refuses a configuration list on a client that would accept
		// TLS 1.2; the outer hello still offers 1.2, as the spec says.
		cfg.EncryptedClientHelloConfigList = ech
		cfg.MinVersion = utls.VersionTLS13
		// Once ECH is accepted uTLS checks the server's answer against its own
		// record of the inner hello, which takes ALPN from the config: the
		// spec's list goes there, or a negotiated h2 reads as unrequested.
		for _, e := range spec.Extensions {
			if a, ok := e.(*utls.ALPNExtension); ok {
				cfg.NextProtos = append([]string(nil), a.AlpnProtocols...)
			}
		}
	}

	uconn := utls.UClient(raw, cfg, utls.HelloCustom)
	if ech != nil {
		uconn.ECHInner = s.echInner // the inner hello the browser builds (scripts/patch-utls.py)
	}
	if err := uconn.ApplyPreset(spec); err != nil {
		return nil, fmt.Errorf("ApplyPreset: %w", err)
	}
	// The handshake runs under the same limit as TCP: a host that accepted the
	// connection and went silent would otherwise eat the whole request budget.
	if err := uconn.HandshakeContext(dialCtx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return uconn, nil
}
