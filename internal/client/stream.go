package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	http "github.com/curlpro/curlpro/third_party/fhttp"
)

// Stream is a response whose body is read in parts.
//
// An ordinary Do() materialises the body whole: for megabyte downloads that is
// wasted memory and a delay before the first byte. Stream hands the body over as
// a stream but requires Close, or the connection stays busy.
// Redirect is a hop of the chain: what the server answered and where it sent us.
//
// The client walks the chain itself, and without this the caller saw only the
// final response: whether there was a hop, and through which addresses, was invisible.
type Redirect struct {
	Status   int    `json:"status"`
	URL      string `json:"url"`
	Location string `json:"location"`
	// Headers is what the server answered this hop with. A chain now hands
	// back what each hop said, not only where it pointed: a Set-Cookie, a
	// Retry-After or an anti-bot's mark on an intermediate 302 was otherwise
	// gone by the time the last response arrived, and only the jar remembered.
	Headers        map[string][]string `json:"headers,omitempty"`
	RawHeaders     [][2]string         `json:"headers_raw,omitempty"`
	RequestHeaders [][2]string         `json:"request_headers,omitempty"`
	Proto          string              `json:"proto,omitempty"`
}

type Stream struct {
	Status  int
	Headers map[string][]string
	// RawHeaders is the header block as it came off the wire: names in the
	// server's case and order, a repeated field once per line. nil for a
	// response that did not come off the wire (the cache's).
	RawHeaders     [][2]string
	RequestHeaders [][2]string
	Proto          string
	URL            string
	// History holds the intermediate responses, first to last.
	History []Redirect
	// Preflights are the CORS preflights sent before the request and its
	// hops, in order; empty when none was needed.
	Preflights []Preflight
	// CookieChanges are the jar records the request changed (TrackCookies).
	CookieChanges []CookieChange
	// Cache is how the session's cache served the response (Response.Cache).
	Cache string
	// Interim are the informational 1xx responses that came before the
	// final one — 103 Early Hints, 100 Continue — in order.
	Interim []Interim
	// Conn is the connection the response came over (nil from the cache),
	// Timing the wait for its headers.
	Conn   *ConnInfo
	Timing *Timing

	body io.ReadCloser
	// resp is the response the body belongs to: its trailers arrive in it
	// when the body ends. trailerMu keeps Trailers from reading them while a
	// Read is writing them (every protocol fills them inside the last Read).
	resp      *http.Response
	trailerMu sync.Mutex

	// closed is atomic: Close arrives both from Python's GC thread (__del__) and
	// from an explicit call, and a plain bool would allow a double close.
	closed atomic.Bool

	// cancel releases the timeout context. Without it the cancellation would keep
	// ticking on a finished request — and leak until it fired.
	cancel context.CancelFunc

	// conn and sess are needed to release the connection exactly when the body is
	// read: for HTTP/1.1 the next request cannot be written before that.
	conn *conn
	sess *Session
}

// Read reads the next part of the body.
func (s *Stream) Read(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, fmt.Errorf("stream is closed")
	}
	s.trailerMu.Lock()
	defer s.trailerMu.Unlock()
	n, err := s.body.Read(p)
	return n, bodyErr(err)
}

// Close releases the connection. Calling it twice is safe.
func (s *Stream) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := s.body.Close()
	if s.cancel != nil {
		s.cancel()
	}
	if s.sess != nil {
		s.sess.release(s.conn)
	}
	return err
}

// DoStream performs a request with retries and redirects, returning a stream
// instead of a ready body.
//
// A retry covers the whole redirect chain: repeating its middle is meaningless,
// because the intermediate responses are already discarded.
// DoStream performs the request and returns the response stream.
//
// A response with Critical-CH is repeated once: Chrome does not wait for the
// next request in that case but asks again immediately with the hints the site
// declared critical.
func (s *Session) DoStream(r *Request) (st *Stream, err error) {
	if r.TrackCookies && r.cookieLog == nil {
		r.cookieLog = &cookieLog{}
	}
	if r.OnExchange != nil {
		traced := *r
		r = &traced
		r.trace = &exchangeTrace{notify: r.OnExchange, limit: r.TraceBodyLimit}
		defer func() {
			if err != nil {
				r.trace.finish("failure", err, 0)
			} else {
				r.trace.finish("response", nil, 0)
			}
		}()
	}
	defer func() {
		// A failed request leaves the jar as it found it — a cancelled one
		// too, which Python cannot undo because no response comes back.
		if err != nil && r.cookieLog != nil {
			_ = s.UndoCookies(r.cookieLog.changes())
		}
		if st != nil {
			st.CookieChanges = r.cookieLog.changes()
		}
	}()
	stream, err := s.doStream(r)
	if err != nil || stream == nil {
		return stream, err
	}
	if u, uerr := url.Parse(stream.URL); uerr == nil {
		s.noteAltSvc(u, stream.Headers)
	}
	// Chromium takes Accept-CH, Critical-CH and the page's permissions
	// policy from a top-level navigation's response only: what a fetch, a
	// subresource or a frame answers with changes nothing (client_hints.cc
	// persists the main frame's). It restarts the navigation on Critical-CH.
	// The retry's own failure is the caller's error (it used to be dropped,
	// and a nil stream came back with a nil error).
	topNav := r.Resource == "" && s.modeFor(r) == ModeNavigate
	if u, uerr := url.Parse(stream.URL); uerr == nil && topNav && s.noteAcceptCH(u, stream.Headers) &&
		isIdempotent(r.Method) && r.BodyStream == nil {
		r.trace.discard(stream, "critical-ch", nil, 0)
		retried, rerr := s.doStream(r)
		if rerr != nil {
			return nil, rerr
		}
		if u2, uerr2 := url.Parse(retried.URL); uerr2 == nil {
			s.noteAcceptCH(u2, retried.Headers)
		}
		return retried, nil
	}
	return stream, nil
}

func (s *Session) doStream(r *Request) (*Stream, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if err := s.checkMode(r); err != nil {
		return nil, err
	}
	if err := r.validate(s.cookieJar() != nil); err != nil {
		return nil, err
	}
	// A zero limit is no deadline at all: the zero time, which send() and
	// the checks below read as "unbounded".
	limit := s.timeout(r)
	var deadline time.Time
	if limit > 0 {
		deadline = time.Now().Add(limit)
	}
	policy := s.retryPolicy(r)

	for attempt := 0; ; attempt++ {
		stream, outcome, err := s.attempt(r, deadline, limit)
		if err == nil {
			return stream, nil
		}

		// A streamed body is gone once sent: nothing to send again.
		exhausted := attempt >= policy.attempts() || r.BodyStream != nil
		// Repeating a non-idempotent method may create a second order: the server
		// may have processed the request and failed to answer in time. Listing it in
		// Methods lifts the ban for server responses (it answered, so it processed
		// the request and invites a retry) but not for network failures after
		// sending: there a retry is safe only when the request was never processed.
		forbidden := !policy.allowsMethod(r.Method)
		if !forbidden && outcome.stream == nil && !isIdempotent(r.Method) && !outcome.unprocessed {
			forbidden = true
		}

		if !outcome.retryable || exhausted || forbidden {
			// A server response is a result, not a client failure. Once the attempts
			// run out we hand the last response over: curl and urllib3 do the same,
			// and it fits raise_for_status being voluntary here too.
			// here as well.
			if outcome.stream != nil {
				return outcome.stream, nil
			}
			return nil, err
		}

		wait := policy.delay(attempt+1, outcome.header)
		if !deadline.IsZero() && time.Now().Add(wait).After(deadline) {
			if outcome.stream != nil {
				return outcome.stream, nil
			}
			return nil, fmt.Errorf("%w (no time left for another attempt within the %s timeout)", err, limit)
		}
		// The sleep is interrupted by the deadline: otherwise, at the end of the
		// budget the client wakes past the limit and hits the server anyway.
		// Timers rather than time.After: a time.After that loses the select is
		// not collected until it fires, and the deadline one can be the whole
		// request budget long. Bounded by the retry count, so a small leak —
		// but a leak per attempt on a hot path is not worth keeping.
		backoff := time.NewTimer(wait)
		var budget *time.Timer
		var budgetC <-chan time.Time // nil without a deadline: never ready
		if !deadline.IsZero() {
			budget = time.NewTimer(time.Until(deadline))
			budgetC = budget.C
		}
		select {
		case <-backoff.C:
			if budget != nil {
				budget.Stop()
			}
		case <-budgetC:
			backoff.Stop()
			if outcome.stream != nil {
				return outcome.stream, nil
			}
			return nil, fmt.Errorf("request timed out after %s", limit)
		}
		// A held response never leaves: the next attempt replaces it.
		// It used to be simply lost together with its body, the connection's busy
		// count and the context cancellation: an HTTP/1.1 connection stayed "busy"
		// forever, and every later request to the host raised a new TLS session.
		if outcome.stream != nil {
			r.trace.discard(outcome.stream, "retry-status", nil, wait)
		} else {
			r.trace.finish("retry-error", err, wait)
		}
	}
}

// discard reads the start of the body and closes the stream without handing it out.
//
// Not all of it is read: the body is needed only for connection reuse, and
// draining a hostile 503 with a gigabyte body is pointless — h1Body throws the
// connection away itself when the body did not end.
func (st *Stream) discard() {
	if st == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(st.body, drainLimit+1))
	_ = st.Close()
}

// attemptOutcome describes how an attempt ended.
//
// stream is non-nil when the server answered with a retryable code: such a
// response is kept whole so it can be handed out if the attempts run out.
//
// unprocessed means the request certainly never reached processing: the
// connection could not be established, or HTTP/2 rejected the stream before
// processing (GOAWAY with a lower last-stream-id, REFUSED_STREAM, an unusable
// connection). Only such failures are safe to retry for non-idempotent methods:
// a network error after sending cannot tell "not received" from "processed, no answer".
type attemptOutcome struct {
	retryable   bool
	unprocessed bool
	header      *http.Response // for reading Retry-After
	stream      *Stream        // the server response, when there is one
}

// attempt performs one try: the whole redirect chain.
//
// Returns whether a retry is worthwhile and the response Retry-After can be
// read from.
func (s *Session) attempt(r *Request, deadline time.Time, limit time.Duration) (
	*Stream, attemptOutcome, error) {

	maxHops := s.maxRedirects(r)
	follow := s.followRedirects(r)

	current, err := s.prepare(r)
	if err != nil {
		return nil, attemptOutcome{}, err
	}
	// The chain initiator: sec-fetch-site is computed from it on every hop.
	// A page, when the caller named one, is the initiator of the whole chain;
	// otherwise the first URL stands in.
	initiator := current.URL
	if page := s.pageFor(r); page != "" {
		initiator = page
	}
	var history []Redirect
	var preflights []Preflight

	policy := s.retryPolicy(r)

	for hop := 0; ; hop++ {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil, attemptOutcome{}, fmt.Errorf("request timed out after %s", limit)
		}

		// The preflight, when a browser would send one — on every hop, since
		// a redirect to another origin is a new request to the standard. A
		// refusal is final for this call: the request is not sent, and a
		// retry would only repeat the OPTIONS.
		if u, perr := parseURL(current.URL); perr == nil {
			if needed, unsafe := s.preflightNeeded(&current, u); needed {
				pf, err := s.preflight(&current, u, unsafe, deadline)
				if err != nil {
					var ce *CORSError
					if errors.As(err, &ce) {
						return nil, attemptOutcome{}, &fatalError{err}
					}
					var up *unprocessedError
					return nil, attemptOutcome{retryable: !isFatal(err),
						unprocessed: errors.As(err, &up)}, err
				}
				preflights = append(preflights, pf)
			}
		}

		current.interim = &interimLog{notify: current.OnInterim}
		current.hop = &hopRecord{}
		current.requestHeaders = nil
		if current.CaptureRequestHeaders || current.trace != nil {
			current.requestHeaders = new(requestHeaderLog)
		}
		current.trace.begin(&current)
		resp, cancel, used, err := s.sendCached(&current, deadline)
		if err != nil {
			// A network error: send() has already thrown the connection out of the
			// pool, so the retry will raise TLS anew.
			var up *unprocessedError
			return nil, attemptOutcome{
				retryable:   !isFatal(err),
				unprocessed: errors.As(err, &up),
			}, err
		}

		current.trace.headers(resp)
		// A response code the server itself uses to invite a retry.
		// The response is kept whole: if the attempts run out, it goes to the caller.
		if policy.attempts() > 0 && r.BodyStream == nil && policy.allowsStatus(resp.StatusCode) {
			held := &Stream{
				Status:         resp.StatusCode,
				Headers:        resp.Header,
				RawHeaders:     resp.RawHeader,
				RequestHeaders: current.requestHeaders.fields(),
				Proto:          resp.Proto,
				URL:            current.URL,
				History:        history,
				Preflights:     preflights,
				body:           idleBodyFor(resp.Body, s.idleTimeout(r), cancel),
				resp:           resp,
				Interim:        current.interim.entries(),
				Cache:          cacheOutcome(resp.Body),
				cancel:         cancel,
				conn:           used,
				sess:           s,
			}
			held.Conn, held.Timing = current.hop.get()
			return nil, attemptOutcome{retryable: true, header: resp, stream: held},
				fmt.Errorf("server returned %s", resp.Status)
		}

		next := ""
		// A 307 or 308 repeats the body, which a streamed one cannot: the
		// response goes back to the caller with its Location.
		keepsBody := resp.StatusCode == http.StatusTemporaryRedirect ||
			resp.StatusCode == http.StatusPermanentRedirect
		if follow && isRedirect(resp.StatusCode) && !(r.BodyStream != nil && keepsBody) {
			if location := resp.Header.Get("Location"); location != "" {
				target, err := redirectTarget(current.URL, location)
				switch {
				case err == nil:
					next = target
					history = append(history, Redirect{
						Status:         resp.StatusCode,
						URL:            current.URL,
						Location:       location,
						Headers:        resp.Header.Clone(),
						RawHeaders:     append([][2]string(nil), resp.RawHeader...),
						RequestHeaders: current.requestHeaders.fields(),
						Proto:          resp.Proto,
					})
				case errors.Is(err, errRedirectUnsupported):
					// The hop is impossible for us rather than by protocol: the
					// response is handed over as is, with its Location inside.
				default:
					current.trace.drain(resp, cancel, s.idleTimeout(r))
					s.release(used)
					return nil, attemptOutcome{}, err
				}
			}
		}
		if next == "" {
			hopConn, hopTiming := current.hop.get()
			// The body is already decompressed here: HTTP/2 by the fhttp transport,
			// HTTP/1.1 by conn.roundTrip, HTTP/3 by sendH3. The Content-Encoding
			// header stays, so decompressing again would fall apart on a signature
			// mismatch.
			return &Stream{
				Status:         resp.StatusCode,
				Headers:        resp.Header,
				RawHeaders:     resp.RawHeader,
				RequestHeaders: current.requestHeaders.fields(),
				Proto:          resp.Proto,
				URL:            current.URL,
				History:        history,
				Preflights:     preflights,
				Cache:          cacheOutcome(resp.Body),
				Interim:        current.interim.entries(),
				Conn:           hopConn,
				Timing:         hopTiming,
				body:           idleBodyFor(resp.Body, s.idleTimeout(r), cancel),
				resp:           resp,
				cancel:         cancel,
				conn:           used,
				sess:           s,
			}, attemptOutcome{}, nil
		}

		// The intermediate response body is drained up to a limit; if it did not
		// end, the connection cannot be reused.
		// Only an HTTP/1.1 connection is lost with an unread body: on HTTP/2
		// closing the body resets its own stream, and a hard close here used
		// to kill every other stream sharing the connection.
		if !current.trace.drain(resp, cancel, s.idleTimeout(r)) && used != nil && used.h2 == nil {
			s.evict(used, true)
		}
		s.release(used)

		if hop >= maxHops {
			return nil, attemptOutcome{}, fmt.Errorf("too many redirects (limit %d)", maxHops)
		}
		current.trace.finish("redirect", nil, 0)
		current = s.nextRequest(&current, next, resp.StatusCode, initiator)
	}
}

// drainLimit is how many body bytes are read for the sake of connection reuse.
// net/http takes the same amount.
//
// Without a limit a hostile 503 with a gigabyte body would be read whole on
// every retry.
const drainLimit = 2 << 10

// drain reads the start of the body and closes it, clearing the request timeout.
//
// Reports whether the body ended within the limit. If it did not, the connection
// cannot be reused: unread bytes are left in the socket, and the next request
// would parse its response out of them.
func drain(resp *http.Response, cancel context.CancelFunc) (drained bool) {
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, drainLimit+1))
	resp.Body.Close()
	if cancel != nil {
		cancel()
	}
	return n <= drainLimit && (err == nil || err == io.EOF)
}
