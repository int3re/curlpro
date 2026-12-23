package curlpro_test

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cp "github.com/curlpro/curlpro"
)

func TestFundataPresetLoopback(t *testing.T) {
	raw, err := os.ReadFile("internal/profile/testdata/fundata.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			hellos := make(chan *tls.ClientHelloInfo, 4)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Accept-CH", "dpr, rtt, downlink, ect")
				fmt.Fprintf(w, "%s/%s/%s/%s", r.Header.Get("Dpr"), r.Header.Get("Rtt"), r.Header.Get("Downlink"), r.Header.Get("Ect"))
			}))
			server.TLS = &tls.Config{MinVersion: version, MaxVersion: version, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				select {
				case hellos <- h:
				default:
				}
				return nil, nil
			}}
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			cert := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			p, err := cp.ImportPreset(raw)
			if err != nil {
				t.Fatal(err)
			}
			p = p.ForClient()
			opts := cp.DefaultOptions()
			opts.CACert = cert
			opts.TrustEnv = false
			opts.Timeout = 5 * time.Second
			s, err := p.NewSession(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var drawn string
			for i := range 4 {
				if i == 2 {
					s.Close()
					s, err = p.NewSession(opts)
					if err != nil {
						t.Fatal(err)
					}
					defer s.Close()
				}
				resp, err := s.Do(&cp.Request{Method: "GET", URL: server.URL})
				if err != nil {
					t.Fatal(err)
				}
				body := string(resp.Body)
				if i%2 == 1 {
					if !slices.Contains([]string{"1/75/5/4g", "1.25/75/5/4g", "1.5/75/5/4g", "2/75/5/4g"}, body) {
						t.Fatalf("unresolved hint %q", body)
					}
					if drawn != "" && drawn != body {
						t.Fatal("hint changed in session")
					}
					drawn = body
				}
			}
			hello := <-hellos
			if hello == nil || !slices.Equal(hello.CipherSuites, []uint16{0x1302, 0x1301, 0xc02f}) ||
				!slices.Equal(hello.SupportedCurves, []tls.CurveID{29, 23, 24}) ||
				!slices.Equal(hello.SupportedProtos, []string{"h2", "http/1.1"}) {
				t.Fatal("negotiation differs from imported settings", hello)
			}
		})
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"unknown_field", "CIPHERS"} {
		f[key] = "invalid"
		b, _ := json.Marshal(f)
		if _, err := cp.ImportPreset(b); err == nil {
			t.Fatal("unrecognized/duplicate field accepted")
		}
		delete(f, key)
	}
	duplicate := strings.Replace(string(raw), "{", `{"httpversion":"1.1",`, 1)
	if _, err := cp.ImportPreset([]byte(duplicate)); err == nil {
		t.Fatal("duplicate key accepted")
	}
}
