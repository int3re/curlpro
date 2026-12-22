package client

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	http "github.com/curlpro/curlpro/third_party/fhttp"
	"github.com/curlpro/curlpro/third_party/fhttp/http2"
)

// send executes a single request under the shared deadline.
// The connection is returned as well: the caller must release it through
// Session.release once the body has been read.
func (s *Session) send(r *Request, deadline time.Time) (*http.Response, context.CancelFunc, *conn, error) {
	u, err := parseURL(r.URL)
	if err != nil {
		return nil, nil, nil, err
	}
	switch u.Scheme {
	case "https", "http":
	default:
		return nil, nil, nil, fmt.Errorf(
			"only http and https are supported, got scheme %q", u.Scheme)
	}

	method := r.Method
	if method == "" {
		method = http.MethodGet
	}

	body, size, err := requestBody(r)
	if err != nil {
		return nil, nil, nil, err
	}
	// The parsed URL, not the caller's string: its host is punycode, lower
	// case and without a default port, which is what a browser puts in Host.
	// An internationalised name used to go out as raw UTF-8.
	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		if c, ok := body.(io.Closer); ok {
			c.Close()
		}
		return nil, nil, nil, err
	}
	if r.TargetRaw != "" {
		rawTarget(req.URL, r.TargetRaw)
	} else {
		setTarget(req.URL, u)
	}
	// The limit lives in the request context: HTTP/2 reads it itself, while
	// HTTP/1.1 moves it onto the socket deadline (see conn.roundTrip).
	//
	// One deadline covers the whole chain rather than each step: otherwise twenty
	// redirects would stretch into twenty timeouts instead of one.
	// The cancel is returned to the caller and invoked when the body is closed:
	// until then reading must stay under the same limit.
	var cancel context.CancelFunc
	if !deadline.IsZero() {
		var ctx context.Context
		ctx, cancel = context.WithDeadline(r.context(), deadline)
		req = req.WithContext(ctx)
	} else if parent := r.context(); parent != context.Background() {
		var ctx context.Context
		ctx, cancel = context.WithCancel(parent)
		req = req.WithContext(ctx)
	}
	if r != nil && r.ConnectTimeout != nil {
		req = req.WithContext(withConnectLimit(req.Context(), *r.ConnectTimeout))
	}
	if !s.decompress(r) {
		req = req.WithContext(context.WithValue(req.Context(), rawBodyKey{}, true))
	}
	if d := s.expectContinue(); d > 0 {
		req = req.WithContext(context.WithValue(req.Context(), expectKey{}, d))
	}
	// The resend after a reused connection died: its dial is the browser's
	// retry (handshakeTLS).
	if r.freshConn {
		req = req.WithContext(context.WithValue(req.Context(), resentKey{}, true))
	}
	// A header set given whole goes as given on HTTP/2 too: Cookie crumbs as
	// they came, a joined Cookie as one field.
	if len(r.HeadersRaw) > 0 {
		req = req.WithContext(context.WithValue(req.Context(), http2.WholeCookie{}, true))
	}
	if p := r.H2Priority; p != nil {
		param := http2.PriorityParam{StreamDep: p.DependsOn, Exclusive: p.Exclusive, Weight: uint8(p.Weight - 1)}
		req = req.WithContext(http2.WithHeaderPriority(req.Context(), func(uint32) http2.PriorityParam { return param }))
	}
	if r.interim == nil {
		r.interim = &interimLog{notify: r.OnInterim}
	}
	req = req.WithContext(withInterim(req.Context(), r.interim))
	req = req.WithContext(withRequestHeaders(req.Context(), r.requestHeaders))

	// ResponseTimeout bounds the wait for the response headers only. It is a
	// timer that cancels the request if nothing has arrived by then, and is
	// stopped the moment the headers are in; the body then reads under the
	// total limit alone. A second context would not do: for HTTP/2 the body
	// is bound to the request context, so cancelling a headers-only context
	// after the headers would kill the read that follows.
	//
	// Armed right before a transport call and disarmed right after it, so no
	// early failure leaves a timer pending, and an HTTP/3 attempt that falls
	// back to TCP arms it afresh for the second try.
	var headersLate atomic.Bool
	var headersTimer *time.Timer
	responseLimit := s.responseTimeout(r)
	// The idle limit aborts a stalled body through the same cancel, so a
	// request with only that limit needs one too.
	if (responseLimit > 0 || s.idleTimeout(r) > 0) && cancel == nil {
		var ctx context.Context
		ctx, cancel = context.WithCancel(req.Context())
		req = req.WithContext(ctx)
	}
	armHeaders := func() {
		if responseLimit <= 0 {
			return
		}
		stop := cancel
		headersTimer = time.AfterFunc(responseLimit, func() {
			headersLate.Store(true)
			stop()
		})
	}
	headersDone := func(err error) error {
		if headersTimer != nil {
			headersTimer.Stop()
			headersTimer = nil
		}
		if err != nil && headersLate.Load() {
			return withCode(CodeTimeout, fmt.Errorf(
				"no response headers within %s (response_timeout)", responseLimit))
		}
		return err
	}
	// Without an explicit size the transport would switch to chunked encoding,
	// which a browser does not use when uploading a file.
	if size >= 0 {
		req.ContentLength = size
	}
	// A streamed body may end with trailers. The map has to exist before the
	// body is written — the HTTP/2 transport decides then whether to end the
	// stream with a HEADERS frame — and is read when the body ends.
	if r.BodyStream != nil {
		if r.BodyTrailer == nil {
			r.BodyTrailer = http.Header{}
		}
		req.Trailer = r.BodyTrailer
	}

	fail := func(err error) (*http.Response, context.CancelFunc, *conn, error) {
		// The body may still be an open file: without closing it the descriptor
		// leaks, and with retries it multiplies by the number of attempts.
		if c, ok := body.(io.Closer); ok {
			c.Close()
		}
		if cancel != nil {
			cancel()
		}
		return nil, nil, nil, err
	}

	// The HTTP/3 branch sits here rather than earlier: before the context existed
	// it went out with no timeout at all, and a stuck request hung forever.
	// sendH3 builds its own headers: it needs no fhttp request.
	// The Alt-Svc upgrade applies to direct connections only: QUIC does not pass
	// through a proxy, and there is nothing to offer there.
	forced := r.protocol()
	if forced == ProtoH3 && s.opts.Dialer != nil && s.opts.DialUDP == nil {
		return fail(&fatalError{configErr("protocol=%s needs UDP, and the session's connections come from the "+
			"caller's dialer, which gives TCP", ProtoH3)})
	}
	// Over cleartext there is no ALPN and no Alt-Svc to act on: h2c is not what
	// a browser does, and QUIC is TLS by definition. Rather than negotiate down
	// silently, an explicit demand for h2 or h3 is refused here — a request that
	// went out as HTTP/1.1 while the caller asked for h3 is worse than an error.
	plain := u.Scheme == "http"
	if plain {
		switch {
		case forced == ProtoH3 || s.opts.HTTP3:
			return fail(&fatalError{fmt.Errorf(
				"HTTP/3 needs TLS: %s cannot be requested for an http:// URL", ProtoH3)})
		case forced == ProtoH2:
			return fail(&fatalError{fmt.Errorf(
				"protocol=%s over http:// would be h2c, which no browser speaks; "+
					"use https:// or let it be HTTP/1.1", ProtoH2)})
		}
	}
	// An Alt-Svc upgrade is our own guess, so it is only taken when the path to
	// the target can carry QUIC: directly, or through a MASQUE proxy. Behind
	// any other proxy the advertisement is left alone — guessing wrong there
	// would cost a request to tell us what the scheme already says.
	viaAltSvc := !plain && forced == "" && !s.opts.HTTP3 && s.altSvcH3(u) &&
		masqueCarriesH3(s.proxyForHost(r, u.Scheme, u.Host)) == nil
	// An HTTPS record naming h3 sends the browser to HTTP/3 on the first
	// request, Alt-Svc or not: Chrome's DNS ALPN job, Firefox's
	// network.dns.use_https_rr_as_altsvc. Only on a direct connection — behind
	// a proxy nothing is resolved here at all.
	viaDNS := false
	// DisableAltSvc turns this one off too: an HTTPS record's alpn=h3 is the
	// same advertisement by DNS, and a caller that asked for no unasked-for
	// HTTP/3 got QUIC from it (Glasso's ticket 5).
	if !plain && forced == "" && !s.opts.HTTP3 && !s.opts.DisableAltSvc && !viaAltSvc && s.profile.HTTP3.Enabled() &&
		!s.h3Broken(u) {
		if px := s.proxyForHost(r, u.Scheme, u.Host); px == "" {
			rec := s.httpsRecord(req.Context(), u, px, dnsRecordWait)
			// An ECH configuration in the record goes with it into QUIC (h3ECH).
			viaDNS = rec.ALPN("h3")
		}
	}
	// A guess races QUIC against TCP and may fall back: a streamed body read
	// by the losing attempt would be gone for the winning one.
	if r.BodyStream != nil || r.NewConnection || r.ConnectionID != 0 {
		viaAltSvc, viaDNS = false, false
	}
	tcpSpec := func() dialSpec {
		forceH1 := s.opts.ForceHTTP1
		if forced != "" {
			forceH1 = forced == ProtoHTTP1
		}
		spec := s.newDialSpec(u, s.proxyForHost(r, u.Scheme, u.Host), forceH1)
		if plain {
			spec.plain = true
		}
		return s.partition(spec, r, u)
	}
	// raced is the TCP connection a race with a guessed QUIC one left the
	// request with (race.go).
	var raced *conn
	if forced == ProtoH3 || (forced == "" && s.opts.HTTP3) || viaAltSvc || viaDNS {
		// The session option was checked when it was created; a request's demand
		// only here: before it the profile might never have been needed.
		if !s.profile.HTTP3.Enabled() {
			return fail(&fatalError{fmt.Errorf(
				"protocol=%s: profile %q has no http3 section",
				ProtoH3, s.profile.Name)})
		}
		proxy := s.proxyForHost(r, u.Scheme, u.Host)
		if proxy != "" {
			if err := proxyCarriesH3(proxy); err != nil {
				return fail(&fatalError{err})
			}
		}
		useH3 := true
		if viaAltSvc || viaDNS {
			// A guess is raced against TCP, as Chrome races it: whichever
			// connection is up first carries the request.
			var err error
			useH3, raced, err = s.raceH3(req.Context(), u, proxy, tcpSpec(), r.freshConn, viaDNS)
			if err != nil {
				return fail(&unprocessedError{err})
			}
		}
		if useH3 {
			if r.trace != nil {
				r.trace.event.Proto = "HTTP/3"
			}
			armHeaders()
			sent := time.Now()
			resp, err := s.sendH3(req.Context(), r, u, proxy)
			err = headersDone(err)
			if err == nil {
				info := s.h3.conns.describe(takeConnKey(resp.Header), resp.TLS)
				info.ResolvedBy = s.resolvedBy(u.Host, proxy)
				info.PeerSettings = takePeerSettings(resp.Header)
				if proxy != "" {
					info.Proxy = redactProxy(proxy)
				}
				r.hop.set(info, time.Since(sent))
				// sendH3 opened its own copy of the body; this one would stay
				// open (and a file locked on Windows) until collected. A
				// streamed body is the same reader, still being sent.
				if closer, ok := body.(io.Closer); ok && r.BodyStream == nil {
					closer.Close()
				}
				// HTTP/3 keeps its own connection inside the transport, nothing to release.
				return fromStdResponse(resp), cancel, nil, nil
			}
			if !viaAltSvc && !viaDNS {
				return fail(err)
			}
			// The upgrade was our guess from the site's advertisement — fall back to
			// TCP and stop trying for a while, as a browser does.
			r.resend("h3-fallback", "HTTP/3", err)
			s.markAltSvcBroken(u)
		}
	}

	c, reused, err := raced, false, error(nil)
	switch {
	case c != nil:
	case r.ConnectionID != 0:
		c, reused, err = s.pinnedConn(r.ConnectionID, tcpSpec(), u.Hostname())
		if err != nil {
			return fail(&fatalError{err})
		}
	default:
		c, reused, err = s.conn(req.Context(), u, tcpSpec(), r.freshConn || r.NewConnection)
	}
	if err != nil {
		// No connection — the request never reached the server, a retry is safe.
		return fail(&unprocessedError{err})
	}
	// The connection is alive, just of the wrong protocol: return it to the pool
	// and fail. A retry is pointless — the server would negotiate the same.
	if forced == ProtoH2 && c.proto != "h2" {
		s.release(c)
		return fail(&fatalError{fmt.Errorf(
			"protocol=%s: server negotiated %s. The ALPN list is left intact on purpose: "+
				"no browser offers h2 alone", ProtoH2, c.proto)})
	}
	if c.h2 == nil && strings.ContainsRune(r.TargetRaw, ' ') {
		s.release(c)
		return fail(&fatalError{configErr("target_raw %q has a space, which splits an HTTP/1.1 request line "+
			"(the server negotiated http/1.1)", r.TargetRaw)})
	}
	// The headers are built after the connection is chosen: HTTP/1.1 order and
	// case depend on what the server negotiated, not on an option.
	s.applyHeaders(req, r, u, c.proto == "http/1.1")
	s.noteMode(r)
	// The HEADERS frame's priority for this request, where the profile
	// weighs requests by what they are (h2priority.go); a caller's own
	// H2Priority, set above, stands.
	if c.h2 != nil && r.H2Priority == nil {
		if p, ok := s.streamPriority(r, headerValue(req.Header, "priority")); ok {
			req = req.WithContext(http2.WithHeaderPriority(req.Context(), func(uint32) http2.PriorityParam { return p }))
		}
	}

	armHeaders()
	sent := time.Now()
	if r.trace != nil {
		r.trace.event.Proto = c.proto
	}
	resp, err := c.roundTrip(req.Context(), req)
	err = headersDone(err)
	if err == nil || r.trace != nil {
		r.hop.set(c.describe(reused), time.Since(sent))
	}
	if err != nil {
		// The connection is no longer usable. For HTTP/2 close it gently: a hard
		// close would cut the streams of neighbouring requests.
		s.release(c)
		// HTTP/1.1 is dead after any failure. An HTTP/2 connection is retired
		// only when it failed as a whole: a cancelled request, a
		// response_timeout or one stream's reset leave it serving the rest,
		// as in a browser — every such error used to cost a new handshake.
		if c.h2 == nil || !c.usable() || connectionDropped(err) || h2Unprocessed(err) {
			s.evict(c, c.h2 == nil)
		}
		// A kept-alive connection can die under a request: the server closed it
		// as the request went out, or a middlebox dropped it while it idled. No
		// response header arrived, so the request goes once more on a new
		// connection — whatever the method, as Chromium does
		// (HttpNetworkTransaction::ShouldResendRequest: the connection was
		// reused and no headers were received). A new connection that fails is
		// not resent: that is a real failure, and retries= decides about it.
		if reused && r.BodyStream == nil && r.ConnectionID == 0 &&
			(connectionDropped(err) || (c.h2 != nil && h2Unprocessed(err))) &&
			req.Context().Err() == nil && (deadline.IsZero() || time.Now().Before(deadline)) {
			if closer, ok := body.(io.Closer); ok {
				closer.Close()
			}
			if cancel != nil {
				cancel()
			}
			// Firefox forgets the peer's tickets first: its retry is a full
			// handshake, and the next connection resumes from the retry's.
			if s.connPolicy.RetryForgetsTickets && s.tlsSessions != nil {
				s.ticketsFor(c.spec).Put(u.Hostname(), nil)
			}
			again := *r
			again.freshConn = true
			again.resend("stale-connection", c.proto, err)
			return s.send(&again, deadline)
		}
		err = fmt.Errorf("request failed: %w", inPhase(PhaseResponse, err))
		if c.h2 != nil && h2Unprocessed(err) {
			return fail(&unprocessedError{err})
		}
		return fail(err)
	}

	if s.useCookies(r) && s.includesCredentials(r, u) {
		s.storeCookies(r, u, s.acceptCookies(resp.Cookies()))
	}
	return resp, cancel, c, nil
}
