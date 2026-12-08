package client

// The hello of a retry. Firefox sends a request again when the connection it
// went out on died before any answer, and the socket of that second try is
// flagged IS_RETRY: nsNSSIOLayer sets the certificate compression algorithms
// only without the flag, so the hello has no compress_certificate (27) and is
// otherwise the browser's. Measured on Firefox 159.0.1 with cmd/hcapture
// -close (capture/h2open/firefox-159-close.json: the POST that raced a
// closing connection came with 16 extensions, the other five connections
// with 17), after a field report saw the same hello at a public echo service
// and could not place it (issues-6). Chromium configures its algorithms once
// for every connection.

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// dyingStand is an HTTP/1.1 TLS server whose first connection answers one
// request, takes the next and closes without a word; every later connection
// answers. It records each connection's hello.
func dyingStand(t *testing.T) (string, func() [][]uint16) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair("../../capture/certs/tls.crt", "../../capture/certs/tls.key")
	if err != nil {
		t.Skipf("no stand certificate: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var hellos [][]uint16
	// No tickets: the retry's hello is compared with the first one, not with
	// a resuming one.
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true}
	const ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	readRequest := func(br *bufio.Reader) bool {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return false
			}
			if line == "\r\n" {
				return true
			}
		}
	}
	go func() {
		for n := 0; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(first bool) {
				rec := &helloRecorder{Conn: c}
				tc := tls.Server(rec, cfg)
				defer tc.Close()
				_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				rec.mu.Lock()
				hello := append([]byte(nil), rec.hello...)
				rec.mu.Unlock()
				mu.Lock()
				hellos = append(hellos, extensionIDs(hello))
				mu.Unlock()
				br := bufio.NewReader(tc)
				for readRequest(br) {
					if _, err := tc.Write([]byte(ok)); err != nil {
						return
					}
					if first {
						// The next request is read and dropped.
						readRequest(br)
						return
					}
				}
			}(n == 0)
		}
	}()
	url := fmt.Sprintf("https://localhost:%d/", ln.Addr().(*net.TCPAddr).Port)
	return url, func() [][]uint16 { mu.Lock(); defer mu.Unlock(); return append([][]uint16(nil), hellos...) }
}

func TestTheRetrysHelloIsTheBrowsers(t *testing.T) {
	const compressCertificate = 27
	for _, tc := range []struct {
		profile string
		drops   bool
	}{{"firefox-159-windows", true}, {"firefox-135-macos", true}, {"chrome-158-windows", false}} {
		t.Run(tc.profile, func(t *testing.T) {
			url, hellos := dyingStand(t)
			s, err := New(auditProfile(t, tc.profile), Options{DefaultHeaders: true, ForceHTTP1: true,
				InsecureSkipVerify: true, Timeout: 10 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			get := func(r Request) {
				t.Helper()
				r.Method, r.URL = "GET", url
				resp, err := s.Do(&r)
				if err != nil {
					t.Fatal(err)
				}
				if resp.Status != 200 {
					t.Fatalf("status %d", resp.Status)
				}
			}
			get(Request{})                    // the first connection
			get(Request{})                    // dies under the request; sent again on a second
			get(Request{NewConnection: true}) // a third, nobody's retry
			seen := hellos()
			if len(seen) != 3 {
				t.Fatalf("%d connections, want the first, the retry's and a new one", len(seen))
			}
			if !has(seen[0], compressCertificate) || !has(seen[2], compressCertificate) {
				t.Fatalf("a hello that is no retry's lost compress_certificate: %v, %v", seen[0], seen[2])
			}
			if got := !has(seen[1], compressCertificate); got != tc.drops {
				t.Errorf("the retry's hello without compress_certificate: %v, want %v (%v)", got, tc.drops, seen[1])
			}
			if want := len(seen[0]); tc.drops {
				if len(seen[1]) != want-1 {
					t.Errorf("the retry's hello has %d extensions, the first %d: more than one differs", len(seen[1]), want)
				}
			} else if len(seen[1]) != want {
				t.Errorf("the retry's hello has %d extensions, the first %d", len(seen[1]), want)
			}
		})
	}
}

// The browser's own two hellos, off the capture: the retry's is the first
// one without extension 27 and nothing else moved.
func TestTheCapturedRetryHelloLacksOnlyCertCompression(t *testing.T) {
	raw, err := os.ReadFile("../../capture/h2open/firefox-159-close.json")
	if err != nil {
		t.Fatal(err)
	}
	var recs []struct {
		Path        string `json:"path"`
		Resumed     bool   `json:"resumed"`
		ClientHello string `json:"client_hello"`
	}
	if err := json.Unmarshal(raw, &recs); err != nil {
		t.Fatal(err)
	}
	var first, retry []uint16
	for _, r := range recs {
		hello, err := base64.StdEncoding.DecodeString(r.ClientHello)
		if err != nil || len(hello) == 0 {
			t.Fatalf("%s: no hello", r.Path)
		}
		ids := extensionIDs(hello)
		switch {
		case has(ids, 41): // resuming
		case has(ids, 27):
			first = ids
		default:
			retry = ids
		}
	}
	if first == nil || retry == nil {
		t.Fatalf("the capture has no first hello or no retry's: %v, %v", first, retry)
	}
	var want []uint16
	for _, id := range first {
		if id != 27 {
			want = append(want, id)
		}
	}
	if fmt.Sprint(retry) != fmt.Sprint(want) {
		t.Errorf("the retry's extensions %v, the first hello's without 27 %v", retry, want)
	}
}
