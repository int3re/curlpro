package client

import (
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func capturedValues(fields [][2]string, name string) []string {
	var values []string
	for _, field := range fields {
		if strings.EqualFold(field[0], name) {
			values = append(values, field[1])
		}
	}
	return values
}

func TestCapturedRequestHeadersRedirect(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "http1", true: "http2"}[h2], func(t *testing.T) {
			seen := make(chan http.Header, 4)
			srv, _ := auditServer(t, h2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				seen <- r.Header.Clone()
				if r.URL.Path == "/first" {
					w.Header().Add("Set-Cookie", "session=one; Path=/; HttpOnly")
					w.Header().Add("Set-Cookie", "other=two; Path=/")
					http.Redirect(w, r, "/last", 303)
					return
				}
				w.Write([]byte("ok"))
			}))
			s := auditSession(t, Options{DefaultHeaders: true, Cookies: true, FollowRedirects: true, ForceHTTP1: !h2})
			r := &Request{Method: "POST", URL: srv.URL + "/first", Body: []byte("abc"), CaptureRequestHeaders: true}
			res := get(t, s, r)
			first, last := <-seen, <-seen
			if len(res.History) != 1 {
				t.Fatalf("history: %v", res.History)
			}
			if got := capturedValues(res.History[0].RequestHeaders, "content-length"); !reflect.DeepEqual(got, first.Values("Content-Length")) {
				t.Fatalf("duplicate or missing content length: %v", got)
			}
			if got := strings.Join(capturedValues(res.RequestHeaders, "cookie"), "; "); got != last.Get("Cookie") || !strings.Contains(got, "session=one") {
				t.Fatalf("cookies differ: %q, server %q", got, last.Get("Cookie"))
			}
			if len(capturedValues(res.History[0].RawHeaders, "set-cookie")) != 2 {
				t.Fatal("lost redirect Set-Cookie")
			}
			r.URL = srv.URL + "/last"
			r.CaptureRequestHeaders = false
			if len(get(t, s, r).RequestHeaders) != 0 {
				t.Fatal("capture enabled without opt-in")
			}
		})
	}
}

func TestCapturedRequestHeadersWireOrder(t *testing.T) {
	srv := startH2Capture(t, []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-length", Value: "0"}})
	s := auditSession(t, Options{DefaultHeaders: true})
	r := get(t, s, &Request{URL: "https://" + srv.addr + "/", CaptureRequestHeaders: true,
		HeadersRaw: [][2]string{{"X-Repeat", "one"}, {"X-Repeat", "two"}, {"Cookie", "a=1"}, {"Cookie", "b=2"}}})
	var regular [][2]string
	for _, field := range r.RequestHeaders {
		if !strings.HasPrefix(field[0], ":") {
			regular = append(regular, field)
		}
	}
	if wire := <-srv.got; !reflect.DeepEqual(regular, wire) {
		t.Fatalf("capture %v, wire %v", regular, wire)
	}
	if len(capturedValues(r.RequestHeaders, ":path")) != 1 {
		t.Fatal("missing pseudo headers")
	}
}

func TestCapturedRequestHeadersHTTP3(t *testing.T) {
	stand := startH3Stand(t)
	s := h3Session(t)
	r := get(t, s, &Request{URL: stand.url("/trace?test=1"), Protocol: ProtoH3, CaptureRequestHeaders: true, Headers: map[string]string{"Cookie": "one=1; two=2", "X-Test": "value"}})
	wire := stand.last(t)
	var names []string
	for _, field := range r.RequestHeaders {
		names = append(names, field[0])
		if wire.Headers[field[0]] != field[1] {
			t.Errorf("%s: capture %q wire %q", field[0], field[1], wire.Headers[field[0]])
		}
	}
	if !reflect.DeepEqual(names, wire.Names) {
		t.Fatalf("order: %v != %v", names, wire.Names)
	}
}

func TestCapturedRequestHeadersPreflightAndCache(t *testing.T) {
	st := newCORSStand(t)
	s := auditSession(t, Options{DefaultHeaders: true, ForceHTTP1: true, Page: corsPage})
	r := get(t, s, &Request{Method: "POST", URL: auditURL(st.srv, "/api"), Mode: ModeFetch, CaptureRequestHeaders: true, Headers: map[string]string{"X-Api-Key": "value"}})
	if len(r.Preflights) != 1 || len(capturedValues(r.Preflights[0].RequestHeaders, "access-control-request-method")) != 1 || len(capturedValues(r.Preflights[0].RequestHeaders, "x-api-key")) != 0 {
		t.Fatal("incorrect preflight capture")
	}
	s, base, _ := cacheSession(t, "chrome-151-windows", &CacheOptions{})
	for i := 0; i < 2; i++ {
		r = get(t, s, &Request{URL: base + "/fresh", CaptureRequestHeaders: true})
		if (len(r.RequestHeaders) == 0) != (i == 1) {
			t.Fatal("cache hit reported unsent headers")
		}
	}
	for i := 0; i < 2; i++ {
		r = get(t, s, &Request{URL: base + "/nocache", CaptureRequestHeaders: true})
	}
	if len(capturedValues(r.RequestHeaders, "if-none-match")) != 1 {
		t.Fatal("lost actual cache validator")
	}
}
