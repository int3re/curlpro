package client

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlpro/curlpro/internal/profile"
)

// The standard library terminates ECH and independently verifies client
// signatures. No test key survives the test or enters the BAS project.
func TestECHWithMLDSA(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name+".pem")
		check(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600))
		return filepath.ToSlash(path)
	}
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	check(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ECH test root"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, rootKey.Public(), rootKey)
	check(err)
	ca, err = x509.ParseCertificate(root)
	check(err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	rootPath := write("root", "CERTIFICATE", root)
	serial := int64(1)
	issue := func(name string, params mldsa.Parameters, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		key, err := mldsa.GenerateKey(params)
		check(err)
		serial++
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, key.Public(), rootKey)
		check(err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	const public = "public.ech.test"
	cfg, priv := echConfigFor(t, 7, public)
	stale, _ := echConfigFor(t, 6, public)
	certs := map[string]tls.Certificate{}
	files := map[string]string{"ca": rootPath}
	for size, params := range map[string]mldsa.Parameters{"44": mldsa.MLDSA44(), "65": mldsa.MLDSA65(), "87": mldsa.MLDSA87()} {
		host := "ml" + size + ".test"
		certs[host] = issue(host, params, x509.ExtKeyUsageServerAuth)
		cl := issue("client.test", params, x509.ExtKeyUsageClientAuth)
		key, err := x509.MarshalPKCS8PrivateKey(cl.PrivateKey)
		check(err)
		files["cert"+size] = write("cert"+size, "CERTIFICATE", cl.Certificate[0])
		files["key"+size] = write("key"+size, "PRIVATE KEY", key)
	}
	for _, host := range []string{public, "retry.test", "missing.test"} {
		certs[host] = issue(host, mldsa.MLDSA44(), x509.ExtKeyUsageServerAuth)
	}
	certs["wrong.test"] = certs["ml44.test"]
	out := os.Getenv("CURLPRO_BAS_ECH_STAND")
	var events io.Writer = io.Discard
	if out != "" {
		log, err := os.Create(filepath.Join(out, "events.jsonl"))
		check(err)
		t.Cleanup(func() { log.Close() })
		events = log
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := 0
		if len(r.TLS.VerifiedChains) > 0 {
			if pub, ok := r.TLS.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); ok {
				client = pub.Parameters().PublicKeySize()
			}
		}
		w.Header().Set("Content-Type", "application/json")
		proof := fmt.Sprintf(`{"ech":%t,"sni":%q,"h2":%t,"tls13":%t,"client":%d,"resumed":%t}`, r.TLS.ECHAccepted, r.TLS.ServerName, r.ProtoMajor == 2, r.TLS.Version == tls.VersionTLS13, client, r.TLS.DidResume)
		fmt.Fprintln(events, proof)
		io.WriteString(w, proof)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: cfg, PrivateKey: priv.Bytes(), SendAsRetry: true}},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, ok := certs[h.ServerName]
			if !ok {
				return nil, fmt.Errorf("unexpected SNI %q", h.ServerName)
			}
			return &cert, nil
		}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	check(err)
	z := newTestZone(t)
	for name := range certs {
		if name == "missing.test" {
			continue
		}
		q := "_" + port + "._https." + name + "."
		published := cfg
		if name == "retry.test" {
			published = stale
		}
		z.setHTTPS(q, []string{"h2"}, echList(published))
	}
	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(z.answer(q))
	}))
	t.Cleanup(doh.Close)
	files["doh"] = doh.URL + "/dns-query"
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root})
	roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: doh.Certificate().Raw})...)
	check(os.WriteFile(rootPath, roots, 0600))
	// Optional interactive run for the native BAS test project.
	if out != "" {
		files["dns"], files["port"] = z.addr, port
		data, err := json.Marshal(files)
		check(err)
		check(os.WriteFile(filepath.Join(out, "stand.json"), data, 0600))
		t.Cleanup(func() { os.Remove(filepath.Join(out, "stand.json")) })
		for end := time.Now().Add(45 * time.Minute); time.Now().Before(end); {
			if _, err := os.Stat(filepath.Join(out, "stop")); err == nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("BAS stand timed out")
	}
	data, err := os.ReadFile("../profile/testdata/fundata.json")
	check(err)
	var preset map[string]any
	check(json.Unmarshal(data, &preset))
	preset["ech"] = "hard"
	preset["sig_hash_algs"] = "mldsa44,mldsa65,mldsa87,ecdsa_secp256r1_sha256,rsa_pss_rsae_sha256"
	data, err = json.Marshal(preset)
	check(err)
	p, err := profile.FromFundata(data)
	check(err)
	for _, tc := range []struct {
		host, size string
		client     int
		wantErr    string
	}{
		{"ml44.test", "44", 1312, ""}, {"ml65.test", "65", 1952, ""}, {"ml87.test", "87", 2592, ""},
		{"retry.test", "", 0, ""}, {"wrong.test", "", 0, "wrong.test"}, {"missing.test", "", 0, "ECH is required"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			dns := z.addr
			if tc.size == "65" {
				dns = files["doh"]
			}
			s, err := New(p, Options{DNS: dns, CACert: rootPath, ClientCert: files["cert"+tc.size], ClientKey: files["key"+tc.size], Timeout: 10 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			r, err := s.Do(&Request{Method: "GET", URL: "https://" + tc.host + ":" + port + "/"})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf(`{"ech":true,"sni":%q,"h2":true,"tls13":true,"client":%d,"resumed":false}`, tc.host, tc.client)
			if r.Conn == nil || !r.Conn.ECH || !r.Conn.Verified || string(r.Body) != want {
				t.Fatalf("unexpected handshake: %s", r.Body)
			}
		})
	}
	if _, err := loadClientCert(files["cert44"], files["key65"]); err == nil {
		t.Fatal("mismatched ML-DSA key accepted")
	}
}
