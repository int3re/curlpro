package client

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	http "github.com/curlpro/curlpro/third_party/fhttp"
	"github.com/curlpro/curlpro/third_party/fhttp/http2"
	utls "github.com/curlpro/curlpro/third_party/utls"
	"golang.org/x/net/http/httpguts"

	"github.com/curlpro/curlpro/internal/profile"
)

// conn is a connection to a server on top of an established TLS session.
//
// The protocol is chosen by the server through ALPN, and the offer list comes
// from the profile: Safari 15 and older Firefox have no "h2" in their
// ClientHello, and forcing it means sending a fingerprint that browser never has.
type conn struct {
	proto string // "h2" or "http/1.1"
	spec  dialSpec

	h2 *http2.ClientConn

	// For HTTP/1.1 requests on one connection are strictly sequential: the
	// response must be read to the end before the next request is written.
	// The mutex serialises the exchange only; closing the socket does not take it.
	mu  sync.Mutex
	raw net.Conn
	br  *bufio.Reader

	// dead is atomic so that usable() need not take c.mu: that one is held for
	// the whole request, and checking usability under it would freeze the pool.
	dead atomic.Bool

	// busy is how many requests hold the connection right now.
	//
	// For HTTP/1.1 that is 0 or 1: until the body is read, the next request
	// cannot be written. roundTrip used to release the mutex right after reading
	// the headers, and a second request wrote over an unread body while parsing
	// its response out of foreign bytes — silent data corruption.
	busy atomic.Int32

	// pooled and lastUsed are read and written only under Session.mu.
	pooled   bool
	lastUsed time.Time

	// idleWatch is where the read watchIdle keeps on an idle HTTP/1.1
	// connection reports; set and cleared under Session.mu.
	idleWatch chan error

	// warm says the connection was up before any request was handed to it
	// (Preconnect): its first request then makes it experienced, where a
	// connection opened for a request needs a second. Under Session.mu.
	warm bool
	// handed counts the requests the pool gave the connection; under
	// Session.mu. The first one is on a new connection, the rest on a reused.
	handed int

	// remote and leaf are the address the connection went to and the
	// certificate the server showed, kept on a direct HTTP/2 connection
	// whose certificate was verified: what pooling by address needs.
	remote string
	leaf   *x509.Certificate

	// info is what the connection is (ConnInfo), set once it is up.
	info ConnInfo
}

// notePeer keeps what ipPooled matches on. Only a verified certificate on a
// direct connection counts: Chrome does not pool over a certificate error,
// and through a proxy the address is the proxy's.
func (c *conn) notePeer(raw net.Conn, state utls.ConnectionState, verified bool) {
	if !verified || len(state.PeerCertificates) == 0 {
		return
	}
	c.remote = raw.RemoteAddr().String()
	c.leaf = state.PeerCertificates[0]
}

// experienced reports whether the connection has been handed a request
// after it came up — what Firefox asks of an HTTP/2 connection before a
// request of the other credentials kind may ride it
// (ConnPolicy.ShareExperienced). Called under Session.mu.
func (c *conn) experienced() bool {
	return c.handed >= 2 || (c.warm && c.handed >= 1)
}

func newH2Conn(cc *http2.ClientConn, spec dialSpec) *conn {
	return &conn{proto: "h2", h2: cc, spec: spec, pooled: true}
}

func newH1Conn(c net.Conn, spec dialSpec) *conn {
	return &conn{proto: "http/1.1", raw: c, br: bufio.NewReader(c), spec: spec, pooled: true}
}

func (c *conn) usable() bool {
	if c.dead.Load() {
		return false
	}
	if c.h2 != nil {
		return c.h2.CanTakeNewRequest()
	}
	return true
}

// watchIdle keeps a read pending on an idle pooled HTTP/1.1 connection, so
// that a server giving it up is noticed the moment it happens: closed (the
// usual end of a keep-alive timeout), reset, or written to unasked — some
// servers send a 408 before closing. The connection is then marked dead and
// the pool never hands it out. Chromium checks the same before reusing a
// socket (IsConnectedAndIdle); net/http keeps such a read on every idle
// connection. Without it the next request went out on a dead connection and
// failed, every time a server's keep-alive timer ran out between two requests.
//
// Called under Session.mu with the connection idle (busy == 0): a pick takes
// the same mutex, so the read cannot start under a request.
func (c *conn) watchIdle() {
	if c.h2 != nil || c.raw == nil || c.idleWatch != nil || c.dead.Load() || c.busy.Load() != 0 {
		return
	}
	// The last request's deadline may still be on the socket; it would end the
	// watch early and blind it.
	_ = c.raw.SetReadDeadline(time.Time{})
	ch := make(chan error, 1)
	c.idleWatch = ch
	go func() {
		_, err := c.br.Peek(1)
		if !isTimeout(err) {
			c.dead.Store(true)
		}
		ch <- err
	}()
}

// endIdleWatch stops the read watchIdle started and reports whether the
// connection is still good. A deadline in the past wakes the pending read with
// a timeout, which leaves no mark on the TLS state: crypto/tls and uTLS treat a
// timeout as temporary and keep what they had read.
func (c *conn) endIdleWatch(ch chan error) bool {
	if ch != nil {
		_ = c.raw.SetReadDeadline(aLongTimeAgo)
		<-ch
		_ = c.raw.SetReadDeadline(time.Time{})
	}
	return !c.dead.Load()
}

// aLongTimeAgo is a deadline that has already passed, as net/http names it.
var aLongTimeAgo = time.Unix(1, 0)

func isTimeout(err error) bool {
	var ne net.Error
	return err != nil && errors.As(err, &ne) && ne.Timeout()
}

// readResponse reads the final response to req.
//
// Nothing at all before the connection ended is an empty response — on a
// reused connection the request is sent again, as Chromium resends on
// ERR_EMPTY_RESPONSE. A response cut off after its first byte is not: the
// server may have processed the request, and Chromium does not resend
// ERR_RESPONSE_HEADERS_TRUNCATED either (partialResponse keeps the two apart).
// Interim 1xx responses — 103 Early Hints, an unsolicited 100 — are skipped,
// as net/http and Chromium skip them; the first one used to be returned as
// the response, with the real one left in the buffer.
func (c *conn) readResponse(req *http.Request) (*http.Response, error) {
	if _, err := c.br.Peek(1); err != nil {
		return nil, err
	}
	for {
		resp, err := http.ReadResponse(c.br, req)
		if err != nil {
			return nil, &partialResponse{err}
		}
		if resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			interimOf(req.Context()).add(resp.StatusCode, resp.Header)
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
}

// partialResponse is a response that began and did not complete.
type partialResponse struct{ err error }

func (e *partialResponse) Error() string { return "response cut off: " + e.err.Error() }
func (e *partialResponse) Unwrap() error { return e.err }

// canTake reports whether the connection can serve one more request.
// HTTP/2 multiplexes, HTTP/1.1 does not.
func (c *conn) canTake() bool {
	if c.h2 != nil {
		return true
	}
	return c.busy.Load() == 0
}

func (c *conn) acquire()       { c.busy.Add(1) }
func (c *conn) release() int32 { return c.busy.Add(-1) }

func (c *conn) roundTrip(ctx context.Context, req *http.Request) (*http.Response, error) {
	if c.h2 != nil {
		// For HTTP/2 the limit comes from the request context: the connection is
		// shared by several streams, and a socket deadline would cut the others.
		resp, err := c.h2.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		if ce := resp.Header.Get("Content-Encoding"); ce != "" && req.Method != http.MethodHead && wantsDecoded(ctx) {
			body, err := decompress(resp.Body, ce)
			if err != nil {
				resp.Body.Close()
				return nil, err
			}
			resp.Body = body
			resp.Uncompressed = true
			resp.ContentLength = -1
		}
		return resp, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dead.Load() {
		return nil, fmt.Errorf("connection is closed")
	}

	// In HTTP/1.1 requests on a connection are sequential, so the limit goes
	// straight onto the socket. Without it a slow response would hang past the
	// declared timeout: a check between attempts does not bound it.
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.raw.SetDeadline(deadline)
	}

	var resp *http.Response
	if wait := expectWait(ctx); wait > 0 && req.Body != nil && req.Body != http.NoBody && expectsContinue(req.Header) {
		// The header block goes first; the body waits for the 100. A final
		// answer before it leaves the body unsent — and the connection
		// unusable, since the server may still read what was announced.
		var early error
		err := req.WriteExpectingContinue(c.raw, func() bool {
			resp, early = c.awaitContinue(ctx, req, wait)
			return resp == nil && early == nil
		})
		if err == nil {
			err = early
		}
		if err != nil {
			c.dead.Store(true)
			return nil, fmt.Errorf("sending request: %w", err)
		}
		if resp != nil {
			c.dead.Store(true)
			return c.finish(ctx, req, resp)
		}
	} else if err := req.Write(c.raw); err != nil {
		c.dead.Store(true)
		return nil, fmt.Errorf("sending request: %w", err)
	}

	// A cancelled context has to interrupt the wait for the headers as well.
	// ReadResponse blocks on the socket and knows nothing of ctx.Done(); the
	// only lever a blocked read has is its deadline, so cancellation pulls it
	// to now. That is how ResponseTimeout reaches HTTP/1.1 — on HTTP/2 the
	// transport watches the context itself. Once the read returns the deadline
	// is put back to the context's, unconditionally: the watcher may have
	// fired a moment after a successful return, and the body must not inherit
	// an expired deadline from that race.
	unblock := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-ctx.Done():
			_ = c.raw.SetReadDeadline(time.Now())
		case <-unblock:
		}
	}()
	resp, err := c.readResponse(req)
	close(unblock)
	<-watched
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.raw.SetReadDeadline(deadline)
	} else {
		_ = c.raw.SetReadDeadline(time.Time{})
	}
	if cerr := ctx.Err(); cerr != nil {
		c.dead.Store(true)
		return nil, fmt.Errorf("reading response: %w", cerr)
	}
	if err != nil {
		c.dead.Store(true)
		return nil, fmt.Errorf("reading response: %w", err)
	}
	return c.finish(ctx, req, resp)
}

// finish wraps a response's body for the connection it came on.
func (c *conn) finish(ctx context.Context, req *http.Request, resp *http.Response) (*http.Response, error) {
	// Close: true in the response means the server will close the connection and
	// it cannot be reused.
	if resp.Close {
		c.dead.Store(true)
	}
	if resp.Body == http.NoBody {
		return resp, nil
	}

	// The body from ReadResponse drains the remainder to EOF on close
	// (transfer.go, the default branch): that is how net/http saves the socket
	// for the next request. Transport works around it with a bodyEOFSignal
	// wrapper, and Transport is not used here — so "read a kilobyte and close"
	// meant downloading the whole body. The h1Body wrapper tracks EOF: an unread
	// connection is cheaper to drop than to drain.
	// Cancelling the request has to reach a body being read too: past the
	// headers only the socket deadline applied, and a cancelled download
	// kept its goroutine and its connection until the full timeout. HTTP/2
	// aborts on the context by itself.
	raw := c.raw
	body := &h1Body{inner: resp.Body, conn: c, want: resp.ContentLength}
	body.unwatch = context.AfterFunc(ctx, func() { _ = raw.SetReadDeadline(aLongTimeAgo) })
	resp.Body = body

	// Decompression on the HTTP/1.1 path is our own. In fhttp it lives in
	// Transport (persistConn.readLoop) and in the HTTP/2 transport; conn.roundTrip
	// goes around both, and before this change the client handed gzip bytes back
	// as the body even though the profile advertises accept-encoding.
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && req.Method != http.MethodHead && wantsDecoded(ctx) {
		body, err := decompress(resp.Body, ce)
		if err != nil {
			resp.Body.Close()
			c.dead.Store(true)
			return nil, err
		}
		resp.Body = body
		resp.Uncompressed = true
		resp.ContentLength = -1
	}
	return resp, nil
}

// expectsContinue finds Expect: 100-continue whatever the case of the name:
// headers_raw keeps the caller's.
func expectsContinue(h http.Header) bool {
	for k, v := range h {
		if strings.EqualFold(k, "Expect") && httpguts.HeaderValuesContainsToken(v, "100-continue") {
			return true
		}
	}
	return false
}

// awaitContinue waits, with the request's header block sent, for the
// server's word on the body: a 100 (nil, nil — send it), its final response
// (returned — do not), or silence for wait (nil, nil — send it anyway, as
// RFC 9110 lets a client that has waited). Other 1xx are logged and waited
// past.
func (c *conn) awaitContinue(ctx context.Context, req *http.Request, wait time.Duration) (*http.Response, error) {
	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.raw.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.raw.SetReadDeadline(aLongTimeAgo) })
	_, err := c.br.Peek(1)
	stop()
	if d, ok := ctx.Deadline(); ok {
		_ = c.raw.SetReadDeadline(d)
	} else {
		_ = c.raw.SetReadDeadline(time.Time{})
	}
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		if isTimeout(err) {
			return nil, nil
		}
		return nil, err
	}
	for {
		resp, err := http.ReadResponse(c.br, req)
		if err != nil {
			return nil, &partialResponse{err}
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		interimOf(req.Context()).add(resp.StatusCode, resp.Header)
		resp.Body.Close()
		if resp.StatusCode == http.StatusContinue {
			return nil, nil
		}
	}
}

// h1Body tracks whether an HTTP/1.1 body reached its end.
//
// Completeness is decided either by EOF or by the number of bytes read against
// Content-Length: decoders such as brotli stop on the last block without asking
// the lower stream for EOF, and without the counter every such response would
// throw away a perfectly good connection.
type h1Body struct {
	mu     sync.Mutex
	inner  io.ReadCloser
	conn   *conn
	want   int64 // Content-Length, or -1
	read   int64
	sawEOF bool
	closed bool
	// unwatch stops the cancellation watch the body is read under.
	unwatch func() bool
}

func (b *h1Body) Read(p []byte) (int, error) {
	n, err := b.inner.Read(p)
	b.mu.Lock()
	b.read += int64(n)
	if err == io.EOF {
		b.sawEOF = true
	}
	b.mu.Unlock()
	return n, err
}

func (b *h1Body) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	complete := b.sawEOF || (b.want >= 0 && b.read >= b.want)
	b.mu.Unlock()
	if b.unwatch != nil {
		b.unwatch()
	}

	if complete {
		return b.inner.Close()
	}
	// An unread body: the socket is closed first, otherwise inner.Close would
	// drain the remainder. A read error from a closed socket is expected and is
	// not passed on — from the caller's side the close went fine.
	b.conn.close()
	_ = b.inner.Close()
	return nil
}

// shutdown gracefully finishes an HTTP/2 connection, waiting for its streams.
func (c *conn) shutdown(ctx context.Context) {
	if c.h2 != nil {
		_ = c.h2.Shutdown(ctx)
		return
	}
	c.close()
}

// close closes the connection immediately.
//
// c.mu is deliberately not taken here: net.Conn.Close is safe from another
// goroutine and interrupts a blocking read. close used to wait for the mutex
// roundTrip holds until ReadResponse returns, and Session.Close queued up
// behind a slow response instead of cutting it off.
func (c *conn) close() {
	c.dead.Store(true)
	if c.h2 != nil {
		c.h2.Close()
		return
	}
	if c.raw != nil {
		c.raw.Close()
	}
}

// setALPN replaces the protocol list in an already built spec.
// Reports whether the extension was found: a miss must be an error rather than
// a silently lost setting.
func setALPN(spec *utls.ClientHelloSpec, protos []string) bool {
	for _, e := range spec.Extensions {
		if alpn, ok := e.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = protos
			return true
		}
	}
	return false
}

// dropALPN removes the ALPN extension: a protocol that names none.
func dropALPN(spec *utls.ClientHelloSpec) {
	kept := spec.Extensions[:0:0]
	for _, e := range spec.Extensions {
		if _, ok := e.(*utls.ALPNExtension); ok {
			continue
		}
		kept = append(kept, e)
	}
	spec.Extensions = kept
}

// offersH2 reports whether a ClientHello offers HTTP/2 in its ALPN.
func offersH2(spec *utls.ClientHelloSpec) bool {
	for _, e := range spec.Extensions {
		if alpn, ok := e.(*utls.ALPNExtension); ok {
			return slices.Contains(alpn.AlpnProtocols, "h2")
		}
	}
	return false
}

// dropSessionTicket removes the session_ticket extension from a spec.
func dropSessionTicket(spec *utls.ClientHelloSpec) {
	kept := spec.Extensions[:0:0]
	for _, e := range spec.Extensions {
		if _, ok := e.(*utls.SessionTicketExtension); ok {
			continue
		}
		kept = append(kept, e)
	}
	spec.Extensions = kept
}

// dropCertCompression removes the compress_certificate extension (27) from
// a spec, however the profile gave it: parsed, or as raw bytes.
func dropCertCompression(spec *utls.ClientHelloSpec) {
	kept := spec.Extensions[:0:0]
	for _, e := range spec.Extensions {
		switch ext := e.(type) {
		case *utls.UtlsCompressCertExtension:
			continue
		case *utls.GenericExtension:
			if ext.Id == 27 {
				continue
			}
		}
		kept = append(kept, e)
	}
	spec.Extensions = kept
}

// resentKey marks the context of a request sent again after the reused
// connection it first went out on died: the dial under it is the browser's
// retry, which Firefox's hello shows (TLSSpec.RetryOmitsCertCompression).
type resentKey struct{}

func resent(ctx context.Context) bool {
	v, _ := ctx.Value(resentKey{}).(bool)
	return v
}

// hybridGroup reports whether a group is a post-quantum hybrid:
// X25519MLKEM768 (0x11ec), SecP256r1MLKEM768 (0x11eb) or the earlier
// X25519Kyber768Draft00 (0x6399) of Chrome 124–130.
func hybridGroup(g utls.CurveID) bool {
	switch g {
	case utls.X25519MLKEM768, 0x11eb, utls.X25519Kyber768Draft00:
		return true
	}
	return false
}

// dropPostQuantum removes the hybrid groups from supported_groups and their
// shares from key_share — see Options.DisablePostQuantum. The extension list,
// ciphers and signature algorithms are untouched. New slices are built rather
// than filtered in place: an extension-list profile hands the spec slices it
// still owns. Reports whether anything was removed.
func dropPostQuantum(spec *utls.ClientHelloSpec) bool {
	removed := false
	for _, e := range spec.Extensions {
		switch ext := e.(type) {
		case *utls.SupportedCurvesExtension:
			kept := make([]utls.CurveID, 0, len(ext.Curves))
			for _, c := range ext.Curves {
				if hybridGroup(c) {
					removed = true
					continue
				}
				kept = append(kept, c)
			}
			ext.Curves = kept
		case *utls.KeyShareExtension:
			kept := make([]utls.KeyShare, 0, len(ext.KeyShares))
			for _, ks := range ext.KeyShares {
				if hybridGroup(ks.Group) {
					removed = true
					continue
				}
				kept = append(kept, ks)
			}
			ext.KeyShares = kept
		}
	}
	return removed
}

// forceMLKEM puts X25519MLKEM768 into the hello — see Options.ForceMLKEM.
// It renames the Kyber draft group where there is one, else adds the group
// after a leading GREASE in supported_groups and its share after the GREASE
// share in key_share, the share left empty for uTLS to generate. Reports
// what it did: "renamed", "added" or "" when the hello already had ML-KEM or
// has no key_share at all (a TLS 1.2 client). New slices, as in
// dropPostQuantum: an extension-list profile hands over slices it owns.
func forceMLKEM(spec *utls.ClientHelloSpec) string {
	var curves *utls.SupportedCurvesExtension
	var shares *utls.KeyShareExtension
	for _, e := range spec.Extensions {
		switch ext := e.(type) {
		case *utls.SupportedCurvesExtension:
			curves = ext
		case *utls.KeyShareExtension:
			shares = ext
		}
	}
	if curves == nil || shares == nil {
		return ""
	}
	for _, c := range curves.Curves {
		if c == utls.X25519MLKEM768 {
			return ""
		}
	}
	renamed := false
	cs := make([]utls.CurveID, 0, len(curves.Curves)+1)
	for _, c := range curves.Curves {
		if c == utls.X25519Kyber768Draft00 {
			c, renamed = utls.X25519MLKEM768, true
		}
		cs = append(cs, c)
	}
	ks := make([]utls.KeyShare, 0, len(shares.KeyShares)+1)
	for _, k := range shares.KeyShares {
		if k.Group == utls.X25519Kyber768Draft00 {
			k = utls.KeyShare{Group: utls.X25519MLKEM768}
		}
		ks = append(ks, k)
	}
	if renamed {
		curves.Curves, shares.KeyShares = cs, ks
		return "renamed"
	}
	at := 0
	if len(cs) > 0 && isGREASECurve(cs[0]) {
		at = 1
	}
	cs = append(cs[:at], append([]utls.CurveID{utls.X25519MLKEM768}, cs[at:]...)...)
	at = 0
	if len(ks) > 0 && isGREASECurve(ks[0].Group) {
		at = 1
	}
	ks = append(ks[:at], append([]utls.KeyShare{{Group: utls.X25519MLKEM768}}, ks[at:]...)...)
	curves.Curves, shares.KeyShares = cs, ks
	return "added"
}

func isGREASECurve(c utls.CurveID) bool { return uint16(c)&0x0f0f == 0x0a0a }

// alpnFromProfile takes the ALPN list out of a profile.
//
// For raw_client_hello profiles the extensions field is empty — there ALPN is
// baked into the bytes and uTLS sets it during ApplyPreset.
func alpnFromProfile(p *profile.Profile) []string {
	for _, e := range p.TLS.Extensions {
		if e.Type == "application_layer_protocol_negotiation" {
			return e.ALPN
		}
	}
	if len(p.TLS.ALPN) > 0 {
		return p.TLS.ALPN
	}
	return nil
}
