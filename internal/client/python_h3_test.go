//go:build pythonh3

package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/curlpro/curlpro/internal/fingerprint"
	"github.com/curlpro/curlpro/internal/quicinitial"
	quic "github.com/curlpro/curlpro/third_party/uquic"
	"github.com/curlpro/curlpro/third_party/uquic/quicvarint"
	utls "github.com/curlpro/curlpro/third_party/utls"
)

// Allow QUIC to size the socket buffers, but keep reads on ReadFrom.
type bufferedPacketConn interface {
	net.PacketConn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

// Keep only the first datagrams of each loopback connection until Accept.
// The JA4 comes from what arrived, independently of the client's profile.
type initialRecorder struct {
	bufferedPacketConn
	mu      sync.Mutex
	packets map[string][][]byte
}

func (r *initialRecorder) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, addr, err := r.bufferedPacketConn.ReadFrom(buf)
	if err == nil && n > 0 && buf[0]&0xf0 == 0xc0 {
		r.mu.Lock()
		key := addr.String()
		if len(r.packets[key]) < 8 {
			r.packets[key] = append(r.packets[key], bytes.Clone(buf[:n]))
		}
		r.mu.Unlock()
	}
	return n, addr, err
}

func (r *initialRecorder) ja4(addr net.Addr) (string, error) {
	r.mu.Lock()
	packets := r.packets[addr.String()]
	delete(r.packets, addr.String())
	r.mu.Unlock()
	hello, err := quicinitial.ClientHello(packets)
	if err != nil {
		return "", err
	}
	fp, err := fingerprint.FromRaw(hello)
	if err != nil {
		return "", err
	}
	return quicJA4(fp.JA4), nil
}

// One observer per connection. Control frames and HEADERS are handled by
// different goroutines, so wait for the update for this specific stream.
type observedH3 struct {
	mu               sync.Mutex
	settings, frames []string
	updates          map[uint64]uint64
}

func h3Number(id uint64) string {
	if id >= 0x21 && (id-0x21)%0x1f == 0 {
		return "GREASE"
	}
	return fmt.Sprint(id)
}

func (o *observedH3) control(typ uint64, payload []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch typ {
	case h3FrameSettings:
		for len(payload) > 0 {
			id, n, err := quicvarint.Parse(payload)
			if err != nil {
				return
			}
			payload = payload[n:]
			value, n, err := quicvarint.Parse(payload)
			if err != nil {
				return
			}
			payload = payload[n:]
			field := h3Number(id)
			if field != "GREASE" {
				field += fmt.Sprintf(":%d", value)
			}
			o.settings = append(o.settings, field)
		}
	case 0xf0700:
		if id, _, err := quicvarint.Parse(payload); err == nil {
			o.updates[id] = typ
		}
	default:
		o.frames = append(o.frames, h3Number(typ))
	}
}

func (o *observedH3) text(id uint64, req h3Request) string {
	deadline := time.Now().Add(2 * time.Second)
	for {
		o.mu.Lock()
		update, ok := o.updates[id]
		if ok || time.Now().After(deadline) {
			defer o.mu.Unlock()
			var pseudo []string
			for _, name := range req.Names {
				if strings.HasPrefix(name, ":") && len(name) > 1 {
					pseudo = append(pseudo, name[1:2])
				}
			}
			return fmt.Sprintf("%s|%s|%d|%s", strings.Join(o.settings, ";"), strings.Join(o.frames, ";"), update, strings.Join(pseudo, ","))
		}
		o.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
}

func TestPythonHTTP3(t *testing.T) {
	pc, tcp := listenSamePort(t)
	defer tcp.Close()
	defer pc.Close()
	_, port, _ := net.SplitHostPort(tcp.Addr().String())
	ca, leaf := testPKI(t, "localhost", "h3ech.test", "public.h3ech.test")
	cfg, key := echConfigFor(t, 9, "public.h3ech.test")
	echKey := utls.EncryptedClientHelloKey{Config: cfg, PrivateKey: key.Bytes(), SendAsRetry: true}
	zone := newTestZone(t)
	q := "_" + port + "._https.h3ech.test."
	zone.mu.Lock()
	zone.https[q], zone.ech[q] = []string{"h3", "h2"}, echList(cfg)
	zone.mu.Unlock()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":`+port+`"; ma=60`)
		w.WriteHeader(200)
	}))
	server.Listener.Close()
	server.Listener = tcp
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
		{Config: echKey.Config, PrivateKey: echKey.PrivateKey, SendAsRetry: true},
	}}
	server.StartTLS()
	defer server.Close()

	rec := &initialRecorder{bufferedPacketConn: pc.(*net.UDPConn), packets: make(map[string][][]byte)}
	listener, err := quic.Listen(rec, &utls.Config{
		Certificates:             []utls.Certificate{{Certificate: leaf.Certificate, PrivateKey: leaf.PrivateKey}},
		EncryptedClientHelloKeys: []utls.EncryptedClientHelloKey{echKey}, NextProtos: []string{"h3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Bool
	var observed atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			state := conn.ConnectionState().TLS
			ja4, err := rec.ja4(conn.RemoteAddr())
			if err != nil {
				t.Errorf("reading received Initial: %v", err)
			}
			o := &observedH3{updates: make(map[uint64]uint64)}
			stand := &h3Stand{control: o.control, answer: func(id uint64, req h3Request) []byte {
				text := ""
				if req.Path == "/fp" {
					text = o.text(id, req)
					observed.Add(1)
					t.Logf("stream %d, JA4 %s, h3_text %s", id, ja4, text)
				}
				if req.Path == "/ech" && state.ECHAccepted && state.ServerName == "h3ech.test" {
					accepted.Store(true)
				}
				var body bytes.Buffer
				w := brotli.NewWriter(&body)
				if err := json.NewEncoder(w).Encode(map[string]string{"h3_text": text, "ja4": ja4}); err != nil {
					t.Error(err)
				}
				if err := w.Close(); err != nil {
					t.Error(err)
				}
				return body.Bytes()
			}}
			go stand.serveConn(conn)
		}
	}()

	settings, err := json.Marshal(map[string]string{"port": port, "ca": ca, "dns": zone.addr})
	if err != nil {
		t.Fatal(err)
	}
	exe := os.Getenv("CURLPRO_TEST_PYTHON")
	if exe == "" {
		exe = "python"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	report := filepath.Join(t.TempDir(), "http3.xml")
	cmd := exec.CommandContext(ctx, exe, "-m", "pytest", "tests/test_http3.py", "tests/test_protocol.py", "--junitxml", report,
		"-m", "network", "-k", "not test_http3_requires_profile_support", "-v", "--tb=short", "-rfs")
	cmd.Dir = filepath.Join("..", "..", "python")
	cmd.Env = append(cmd.Environ(), "CURLPRO_TEST_HTTP3="+string(settings))
	output, err := cmd.CombinedOutput()
	t.Logf("loopback integration\n%s", output)
	if err != nil {
		t.Fatal(err)
	}
	// pytest exits successfully even if a network fixture skipped tests.
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Cases []struct {
			Skipped *struct{} `xml:"skipped"`
			Name    string    `xml:"name,attr"`
		} `xml:"testsuite>testcase"`
	}
	if err := xml.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Cases) != 9 {
		t.Errorf("expected 9 HTTP/3 tests, got %d", len(result.Cases))
	}
	for _, c := range result.Cases {
		if c.Skipped != nil {
			t.Errorf("loopback test %s was skipped", c.Name)
		}
	}
	if !accepted.Load() {
		t.Error("no /ech request over QUIC with accepted ECH")
	}
	if n := observed.Load(); n != 8 {
		t.Errorf("received %d fingerprint requests, expected 8", n)
	}
}
