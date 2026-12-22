package client

import (
	"context"
	"io"
	"time"

	http "github.com/curlpro/curlpro/third_party/fhttp"
)

// Exchange describes one send or cache lookup. Sequence starts at one for
// each DoStream call. RequestBody is the in-memory payload, not a byte ACK.
// The final response is reported at headers, before the caller reads it.
type Exchange struct {
	Response
	Sequence            int
	Method, Kind        string
	RequestBody         []byte
	Elapsed, RetryDelay time.Duration
	Err                 error
	BodyIncomplete      bool
}

// Copies made for redirects, conditional requests and retries all share this
// cursor. Keep just the active exchange. Transport callbacks use their own
// locked header logs and never call user code from a connection goroutine.
type exchangeTrace struct {
	notify  func(Exchange)
	limit   int64
	seq     int
	start   time.Time
	fields  *requestHeaderLog
	interim *interimLog
	hop     *hopRecord
	event   Exchange
}

func (t *exchangeTrace) begin(r *Request) {
	if t == nil {
		return
	}
	t.seq++
	t.start = time.Now()
	t.fields, t.interim, t.hop = r.requestHeaders, r.interim, r.hop
	t.event = Exchange{Sequence: t.seq, Method: r.Method, RequestBody: r.Body}
	if t.event.Method == "" {
		t.event.Method = http.MethodGet
	}
	t.event.URL = r.URL
}

func (t *exchangeTrace) finish(kind string, err error, wait time.Duration) {
	if t == nil || t.start.IsZero() {
		return
	}
	e := t.event
	e.Elapsed, e.Kind, e.RetryDelay = time.Since(t.start), kind, wait
	if e.Elapsed >= wait {
		e.Elapsed -= wait
	}
	if err != nil {
		e.Err = err
	}
	e.RequestHeaders = t.fields.fields()
	e.Interim = t.interim.entries()
	e.Conn, e.Timing = t.hop.get()
	t.start = time.Time{}
	t.event = Exchange{}
	t.notify(e)
}

func (t *exchangeTrace) headers(resp *http.Response) {
	if t == nil {
		return
	}
	t.event.Status, t.event.Proto = resp.StatusCode, resp.Proto
	t.event.Headers, t.event.RawHeaders = resp.Header, resp.RawHeader
	t.event.Cache = cacheOutcome(resp.Body)
}

func (t *exchangeTrace) read(body io.Reader, resp *http.Response) bool {
	data, err := io.ReadAll(io.LimitReader(body, t.limit))
	// Probe EOF without allocating limit+1 or overflowing a caller's limit.
	if err == nil && int64(len(data)) == t.limit {
		var more int64
		more, err = io.CopyN(io.Discard, body, 1)
		if err == io.EOF {
			err = nil
		}
		t.event.BodyIncomplete = more != 0
	}
	t.event.Body = data
	if err != nil {
		t.event.Err, t.event.BodyIncomplete = bodyErr(err), true
	}
	if resp != nil && !t.event.BodyIncomplete {
		t.event.Trailers, t.event.TrailersRaw = sentTrailers(resp.Trailer), resp.RawTrailer
	}
	return !t.event.BodyIncomplete
}

func (t *exchangeTrace) drain(resp *http.Response, cancel context.CancelFunc, idle time.Duration) bool {
	if t == nil || t.limit <= 0 {
		return drain(resp, cancel)
	}
	body := idleBodyFor(resp.Body, idle, cancel)
	done := t.read(body, resp)
	body.Close()
	if cancel != nil {
		cancel()
	}
	return done
}

func (t *exchangeTrace) discard(st *Stream, kind string, err error, delay time.Duration) {
	if st != nil {
		if t != nil && t.limit > 0 {
			t.read(st, st.resp)
			st.Close()
		} else if kind == "critical-ch" {
			st.Close()
		} else {
			st.discard()
		}
	}
	t.finish(kind, err, delay)
}

// One logical hop may try HTTP/3 then TCP, or replace a stale connection.
// Reset even when the new dial fails before writing any headers.
func (r *Request) resend(kind, proto string, err error) {
	if r.trace != nil {
		r.trace.event.Proto = proto
		r.trace.finish(kind, err, 0)
		if h := r.hop; h != nil {
			h.mu.Lock()
			h.conn, h.timing = nil, nil
			h.mu.Unlock()
		}
		if l := r.interim; l != nil {
			l.mu.Lock()
			l.list = nil
			l.mu.Unlock()
		}
	}
	if l := r.requestHeaders; l != nil {
		l.mu.Lock()
		l.list = nil
		l.mu.Unlock()
	}
	r.trace.begin(r)
}
