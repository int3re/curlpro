package client

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	uhttp3 "github.com/curlpro/curlpro/third_party/uquic/http3"
	utls "github.com/curlpro/curlpro/third_party/utls"
)

// Reserve both sides before advertising a single origin. An available TCP
// port may be reserved for UDP on Windows.
func startDualProtocolStand(t *testing.T, handler http.Handler) (*httptest.Server, net.PacketConn) {
	t.Helper()
	udp, ln := listenSamePort(t)
	t.Cleanup(func() { udp.Close() })
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener.Close()
	srv.Listener = ln
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, udp
}

// Exercise Alt-Svc and per-request overrides on one origin even when the
// external HTTP/3 services are unreachable. The response names the protocol
// observed by the server, so a client-side label alone cannot pass the test.
func TestProtocolSwitchesOnOneOrigin(t *testing.T) {
	tcp, udp := startDualProtocolStand(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(r.Host)
		w.Header().Set("Alt-Svc", `h3=":`+port+`"; ma=60`)
		io.WriteString(w, r.Proto)
	}))
	cert := tcp.TLS.Certificates[0]
	h3 := &uhttp3.Server{
		TLSConfig: &utls.Config{
			Certificates: []utls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}},
			NextProtos:   []string{"h3"},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "br")
			bw := brotli.NewWriter(w)
			io.WriteString(bw, r.Proto)
			bw.Close()
		}),
	}
	go func() { _ = h3.Serve(udp) }()
	t.Cleanup(func() { h3.Close() })
	url := auditURL(tcp, "/switch")
	get := func(s *Session, protocol string) string {
		t.Helper()
		resp, err := s.Do(&Request{Method: "GET", URL: url, Protocol: protocol})
		if err != nil {
			t.Fatalf("protocol %q: %v", protocol, err)
		}
		if resp.Status != 200 || string(resp.Body) != resp.Proto {
			t.Fatalf("protocol %q: status %d, client %s, server body %q", protocol, resp.Status, resp.Proto, resp.Body)
		}
		if resp.Proto == "HTTP/3.0" && !strings.HasPrefix(resp.Conn.JA4, "q13d") {
			t.Fatalf("unexpected QUIC JA4: %s", resp.Conn.JA4)
		}
		return resp.Proto
	}
	s := auditSession(t, Options{DefaultHeaders: true, DNS: "off"})
	if got := get(s, ""); got != "HTTP/2.0" {
		t.Fatalf("initial connection used %s", got)
	}
	// A reused h2 connection may answer before the QUIC handshake completes.
	deadline := time.Now().Add(3 * time.Second)
	for get(s, "") != "HTTP/3.0" {
		if time.Now().After(deadline) {
			t.Fatal("no upgrade after Alt-Svc")
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, step := range []struct{ protocol, want string }{
		{ProtoH2, "HTTP/2.0"}, {ProtoHTTP1, "HTTP/1.1"}, {ProtoH3, "HTTP/3.0"},
	} {
		if got := get(s, step.protocol); got != step.want {
			t.Fatalf("forced %q: got %s", step.protocol, got)
		}
	}
	fresh := auditSession(t, Options{DefaultHeaders: true})
	if got := get(fresh, ProtoH3); got != "HTTP/3.0" {
		t.Fatalf("forced first request used %s", got)
	}
	forced := auditSession(t, Options{DefaultHeaders: true, HTTP3: true})
	if got := get(forced, ProtoHTTP1); got != "HTTP/1.1" {
		t.Fatalf("override used %s", got)
	}
	for i := 0; i < 4; i++ {
		if got := get(forced, ""); got != "HTTP/3.0" {
			t.Fatalf("request %d after override used %s", i+1, got)
		}
	}
}
