package profile

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	utls "github.com/curlpro/curlpro/third_party/utls"
)

func testFundata(t *testing.T) fundataConfig {
	t.Helper()
	f := fundataConfig{
		FundataTLS: FundataTLS{MinVersion: "1.2", MaxVersion: "1.3", Ciphers: "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,ECDHE-RSA-AES128-GCM-SHA256",
			Curves: "X25519MLKEM768:X25519:P-256:P-384", Signatures: "mldsa44,ecdsa_secp256r1_sha256,rsa_pss_rsae_sha256,rsa_pkcs1_sha256",
			ECH: "attempt", ALPN: true, ALPS: true, NewALPS: true, Compression: "brotli", Grease: true, Renegotiation: true, StatusRequest: true, SessionTicket: true,
			SCT: true, EMS: true, Order: "27-16-65281-65037-51764-18-51-43-17613-11-0-45-35-5-10-23-13", KeyShares: 3,
			TrustAnchors: "00080401020304020102"},
		HTTPVersion: "2", Headers: []string{"User-Agent: Test Windows NT 10.0 Chrome/159.0.0.0", "Accept: text/plain"},
		Hints:    []string{"device-memory: #random-memory#", "sec-ch-device-memory: #random-memory#", "dpr: #random-dpr#", "sec-ch-dpr: #random-dpr#"},
		Settings: "4:6291456;2:0;1:65536;6:262144", Window: 15663105, Pseudo: "masp", Weight: 171, Exclusive: true, Split: true,
	}
	f.Orders.Navigate = []string{"User-Agent", "Accept", "Device-Memory", "sec-ch-device-memory", "DPR", "sec-ch-dpr", "Cookie"}
	return f
}

func fromTestFundata(t *testing.T, f fundataConfig) *Profile {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	p, err := FromFundata(data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFundataTLSFields(t *testing.T) {
	f := testFundata(t)
	f.PermuteAnchors = true
	f.NoTicketReuse = new(bool)
	*f.NoTicketReuse = true
	p := fromTestFundata(t, f)
	spec, err := BuildSpec(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.CipherSuites, []uint16{GreaseValue, 0x1302, 0x1301, 0xc02f}) || spec.TLSVersMin != 0x303 || spec.TLSVersMax != 0x304 {
		t.Fatal(spec)
	}
	want := []string{"GREASE", "compress_certificate", "application_layer_protocol_negotiation", "renegotiation_info", "encrypted_client_hello", "trust_anchors", "signed_certificate_timestamp", "key_share", "supported_versions", "application_settings_new", "ec_point_formats", "server_name", "psk_key_exchange_modes", "session_ticket", "status_request", "supported_groups", "extended_master_secret", "signature_algorithms", "GREASE"}
	if len(p.TLS.Extensions) != len(want) {
		t.Fatal(len(p.TLS.Extensions))
	}
	for i, e := range p.TLS.Extensions {
		if e.Type != want[i] {
			t.Fatal(i, e.Type)
		}
	}
	if p.TLS.ECHMode != "attempt" || p.TLS.TrustAnchorsOrder != TrustAnchorsPerProcess || !(*p.TLS.ResumeOmitsSessionTicket) {
		t.Fatal(p.TLS)
	}
	var keys, trust, signatures bool
	for _, e := range spec.Extensions {
		switch v := e.(type) {
		case *utls.KeyShareExtension:
			keys = len(v.KeyShares) == 3 && v.KeyShares[1].Group == 4588 && v.KeyShares[2].Group == 29
		case *utls.GenericExtension:
			trust = v.Id == 51764 && reflect.DeepEqual(v.Data, []byte{0, 8, 4, 1, 2, 3, 4, 2, 1, 2})
		case *utls.SignatureAlgorithmsExtension:
			signatures = reflect.DeepEqual(v.SupportedSignatureAlgorithms, []utls.SignatureScheme{0x904, 0x403, 0x804, 0x401})
		}
	}
	if !keys || !trust || !signatures {
		t.Fatal(keys, trust, signatures)
	}
	if p.BasedOn != "" || p.HTTP2.Settings[0].ID != 4 || *p.HTTP2.StreamWeight != 171 {
		t.Fatal(p)
	}
}

func TestFundataFalseAndVersion(t *testing.T) {
	f := testFundata(t)
	f.Order = ""
	f.MaxVersion = "1.2"
	f.KeyShares = 0
	f.Grease, f.ALPN, f.ALPS, f.EMS, f.SCT, f.StatusRequest, f.SessionTicket, f.Renegotiation = false, false, false, false, false, false, false, false
	f.ECH = "off"
	f.Compression, f.TrustAnchors = "", ""
	f.HTTPVersion = "1.1"
	p := fromTestFundata(t, f)
	spec, err := BuildSpec(p)
	if err != nil {
		t.Fatal(err)
	}
	if spec.TLSVersMax != 0x303 || len(spec.Extensions) != 4 || p.TLS.ECHMode != "off" {
		t.Fatal(spec, p.TLS)
	}
	for _, id := range spec.CipherSuites {
		if id == GreaseValue {
			t.Fatal("grease retained")
		}
	}
}

func TestFundataRejectsInvalid(t *testing.T) {
	for _, mutate := range []func(*fundataConfig){
		func(f *fundataConfig) { f.Ciphers = "not-supported" },
		func(f *fundataConfig) { f.Curves = "P-256:P-256" },
		func(f *fundataConfig) { f.Signatures = "rsa_unsupported" },
		func(f *fundataConfig) { f.MinVersion = "1.0" },
		func(f *fundataConfig) { f.MinVersion = "1.3"; f.MaxVersion = "1.2" },
		func(f *fundataConfig) { f.Compression = "unknown" },
		func(f *fundataConfig) { f.TrustAnchors = "00020180" },
		func(f *fundataConfig) { f.TrustAnchors = "00070401020304020102" },
		func(f *fundataConfig) { f.KeyShares = 1 },
		func(f *fundataConfig) { f.Order = "0-0" },
		func(f *fundataConfig) { f.ALPS = true; f.ALPN = false },
		func(f *fundataConfig) { f.ECH = "unknown" },
		func(f *fundataConfig) { f.Settings = "2:3" },
		func(f *fundataConfig) { f.Settings = "1:4;01:4" },
		func(f *fundataConfig) { f.Headers = append(f.Headers, "Cookie: private") },
		func(f *fundataConfig) { f.Hints = []string{"DPR: #random-memory#"} },
		func(f *fundataConfig) { f.Hints = []string{"DPR: #random-unknown#"} },
	} {
		f := testFundata(t)
		mutate(&f)
		data, _ := json.Marshal(f)
		if _, err := FromFundata(data); err == nil {
			t.Fatal("accepted invalid import", string(data))
		}
	}
}

func TestFundataDynamicConcurrentSessions(t *testing.T) {
	f := testFundata(t)
	f.Hints = nil
	for token, headers := range hintTokens {
		for _, h := range headers {
			f.Hints = append(f.Hints, h+": "+token)
		}
	}
	p := fromTestFundata(t, f)
	before, _ := json.Marshal(p)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := p.ForSession()
			v := c.ClientHints.Values
			if !slices.Contains([]string{"2", "4", "8"}, v["device-memory"]) || v["device-memory"] != v["sec-ch-device-memory"] || v["dpr"] != v["sec-ch-dpr"] {
				t.Error(v)
			}
			if v["viewport-width"] != v["sec-ch-viewport-width"] || v["viewport-height"] != v["sec-ch-viewport-height"] ||
				!slices.Contains([]string{"1280x720", "1366x768", "1440x900", "1536x864", "1920x1080"}, v["viewport-width"]+"x"+v["viewport-height"]) ||
				!slices.Contains([]string{"4g/10/50", "4g/5/75", "4g/2/100", "3g/0.75/300"}, v["ect"]+"/"+v["downlink"]+"/"+v["rtt"]) {
				t.Error("inconsistent dimensions or network tuple", v)
			}
			for _, value := range v {
				if strings.Contains(value, "#random-") {
					t.Error("unresolved token")
				}
			}
			if !reflect.DeepEqual(c.ForSession().ClientHints.Values, v) {
				t.Error("changed on reconnect")
			}
		}()
	}
	wg.Wait()
	after, _ := json.Marshal(p)
	if !slices.Equal(before, after) {
		t.Fatal("shared profile mutated")
	}
}
