package client

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExchangeTraceRetryChain(t *testing.T) {
	var attempts atomic.Int32
	large := strings.Repeat("xyz", 30000)
	srv, _ := auditServer(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			w.Header().Set("Location", "/last")
			w.WriteHeader(302)
			io.WriteString(w, "redirect body")
			return
		}
		if attempts.Add(1) == 1 {
			w.Header().Set("X-Answer", "temporary")
			w.WriteHeader(503)
			io.WriteString(w, large)
			return
		}
		io.WriteString(w, "ready")
	}))
	s := auditSession(t, Options{FollowRedirects: true, Retry: &RetryPolicy{Attempts: 1, Backoff: time.Millisecond}})
	var got []Exchange
	req := &Request{URL: srv.URL + "/first", TraceBodyLimit: int64(len(large)), OnExchange: func(e Exchange) { got = append(got, e) }}
	res := get(t, s, req)
	if len(got) != 4 || string(res.Body) != "ready" || len(res.History) != 1 {
		t.Fatalf("%d events, response %d", len(got), res.Status)
	}
	for i, kind := range []string{"redirect", "retry-status", "redirect", "response"} {
		e := got[i]
		if e.Kind != kind || e.Sequence != i+1 || e.Err != nil || e.BodyIncomplete || len(e.RequestHeaders) == 0 {
			t.Fatalf("exchange %d: %s (%v)", i, e.Kind, e.Err)
		}
	}
	if got[1].Status != 503 || got[1].RetryDelay <= 0 || string(got[1].Body) != large ||
		string(got[0].Body) != "redirect body" || len(got[3].Body) != 0 || got[3].Status != 200 {
		t.Fatal("retry body, delay or final response lost")
	}
}

func TestExchangeTraceConnectionFailures(t *testing.T) {
	for _, reused := range []bool{false, true} {
		srv, _, hits := staleServer(t, true, false, 0, func(n int32) bool { return (!reused && n == 1) || (reused && n == 2) })
		s := auditSession(t, Options{ForceHTTP1: true})
		if reused {
			get(t, s, &Request{URL: auditURL(srv, "/prime")})
		}
		var got []Exchange
		r := &Request{URL: auditURL(srv, "/test"), OnExchange: func(e Exchange) { got = append(got, e) }}
		if !reused {
			r.Retry = &RetryPolicy{Attempts: 1, Backoff: time.Millisecond}
		}
		_, err := s.Do(r)
		if len(got) != 2 || hits("GET /test") != 2 || got[0].Err == nil || len(got[0].RequestHeaders) == 0 || len(got[1].RequestHeaders) == 0 {
			t.Fatalf("reused %t: %d events, error %v", reused, len(got), err)
		}
		if reused && (err != nil || got[0].Kind != "stale-connection" || got[1].Kind != "response" || got[0].Conn == nil || got[1].Conn == nil || got[0].Conn.ID == got[1].Conn.ID) {
			t.Fatal("stale connection was not distinguished from its replacement")
		}
		if !reused && (err == nil || got[0].Kind != "retry-error" || got[1].Kind != "failure") {
			t.Fatal("lost terminal failure")
		}
	}
}

func TestExchangeTraceRefusedPreflight(t *testing.T) {
	st := newCORSStand(t)
	st.answer = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403); io.WriteString(w, "denied") }
	s := auditSession(t, Options{Page: corsPage, DefaultHeaders: true})
	var got []Exchange
	_, err := s.Do(&Request{URL: auditURL(st.srv, "/api"), Method: "POST", Mode: ModeFetch, Headers: map[string]string{"X-Api-Key": "fixture"},
		Body: []byte("unsent"), TraceBodyLimit: 3, OnExchange: func(e Exchange) { got = append(got, e) }})
	if err == nil || len(got) != 1 || got[0].Method != "OPTIONS" || got[0].Status != 403 || !got[0].BodyIncomplete ||
		string(got[0].Body) != "den" || len(got[0].RequestBody) > 0 || got[0].Err == nil {
		t.Fatalf("refusal: %+v", got)
	}
}

func TestWebSocketTraceControlAndFragments(t *testing.T) {
	done := make(chan bool, 1)
	url := wsServerWith(t, "X-Example: one\r\nX-Example: two\r\n", func(c net.Conn, br *bufio.Reader) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		c.Write([]byte{1, 1, 'a', 0x89, 1, '!', 0x80, 1, 'b', 0x8a, 0, 0x88, 5, 3, 232, 'b', 'y', 'e'})
		// Masked pong and masked two-byte close reply.
		var replies [15]byte
		_, err := io.ReadFull(br, replies[:])
		done <- err == nil && replies[0] == 0x8a && replies[6]^replies[2] == '!' && replies[7] == 0x88
	})
	s := auditSession(t, Options{DefaultHeaders: true})
	var events []WebSocketEvent
	ws, err := s.DialWebSocket(url, WebSocketOptions{Timeout: 3 * time.Second, OnTrace: func(e WebSocketEvent) {
		e.Payload = bytes.Clone(e.Payload)
		events = append(events, e)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(1000, "")
	if msg, err := ws.Recv(); err != nil || string(msg.Data) != "ab" {
		t.Fatal("fragmented message lost", err)
	}
	if _, err := ws.Recv(); Code(err) != CodeWSClosed || !<-done {
		t.Fatal("close or pong failed", err)
	}
	if len(events) != 9 {
		t.Fatalf("%d events: %+v", len(events), events)
	}
	h := events[0].Handshake
	if h == nil || h.Status != 101 || len(capturedValues(h.RawHeaders, "x-example")) != 2 || len(capturedValues(h.RequestHeaders, "Sec-WebSocket-Key")) != 1 {
		t.Fatal("upgrade incomplete")
	}
	for i, op := range []byte{1, 9, 10, 0, 1, 10, 8, 8} {
		e := events[i+1]
		if e.Opcode != op || e.Outgoing != (i == 2 || i == 7) || e.Masked != e.Outgoing {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
	if events[1].FIN || !events[4].FIN || events[5].Kind != "message" || string(events[5].Payload) != "ab" ||
		events[7].CloseCode != 1000 || events[7].CloseReason != "bye" {
		t.Fatal("frame metadata lost")
	}
}

func TestWebSocketTraceRejectedHandshake(t *testing.T) {
	srv, _ := auditServer(t, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Why", "fixture")
		w.WriteHeader(403)
		io.WriteString(w, "unavailable")
	}))
	s := auditSession(t, Options{})
	var events []WebSocketEvent
	_, err := s.DialWebSocket(wsURL(srv), WebSocketOptions{TraceBodyLimit: 128, OnTrace: func(e WebSocketEvent) { events = append(events, e) }})
	if err == nil || len(events) != 1 || events[0].Err == nil || events[0].Handshake.Status != 403 ||
		string(events[0].Handshake.Body) != "unavailable" || events[0].BodyIncomplete {
		t.Fatalf("rejection missing: %+v", events)
	}
}
