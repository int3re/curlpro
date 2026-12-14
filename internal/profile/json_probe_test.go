package profile

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	utls "github.com/curlpro/curlpro/third_party/utls"
)

// Compare the decoded values, including their order. Some code points in
// captured profiles (e.g. signature scheme 2308) have no dictionary entry.
func TestJSONCodecAcceptsNumericValues(t *testing.T) {
	cases := []struct {
		name string
		ext  string
		want utls.TLSExtension
	}{
		{"groups by name", `{"name":"supported_groups","named_group_list":["GREASE","x25519","secp256r1"]}`,
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.GREASE_PLACEHOLDER, 29, 23}}},
		{"groups by number", `{"name":"supported_groups","named_group_list":[4588,29,23]}`,
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{4588, 29, 23}}},
		{"versions by name", `{"name":"supported_versions","versions":["GREASE","TLS 1.3","TLS 1.2"]}`,
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.GREASE_PLACEHOLDER, 772, 771}}},
		{"versions by number", `{"name":"supported_versions","versions":[772,771]}`,
			&utls.SupportedVersionsExtension{Versions: []uint16{772, 771}}},
		{"sigalgs by name", `{"name":"signature_algorithms","supported_signature_algorithms":["ecdsa_secp256r1_sha256"]}`,
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{1027}}},
		{"sigalgs by number", `{"name":"signature_algorithms","supported_signature_algorithms":[2308,1027]}`,
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{2308, 1027}}},
		{"key_share by number", `{"name":"key_share","client_shares":[{"group":4588},{"group":29}]}`,
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: 4588}, {Group: 29}}}},
		{"ALPS, the new one", `{"name":"application_settings_new","supported_protocols":["h2"]}`,
			&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h2"}}},
		{"compress_cert as a number", `{"name":"compress_certificate","algorithms":[2]}`,
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{2}}},
		{"cert signatures", `{"name":"signature_algorithms_cert","supported_signature_algorithms":[2308,"ecdsa_secp256r1_sha256"]}`,
			&utls.SignatureAlgorithmsCertExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{2308, 1027}}},
		{"delegated signatures", `{"name":"delegated_credentials","supported_signature_algorithms":["GREASE",2308]}`,
			&utls.FakeDelegatedCredentialsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{utls.GREASE_PLACEHOLDER, 2308}}},
		{"points", `{"name":"ec_point_formats","ec_point_format_list":["uncompressed",255]}`,
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0, 255}}},
		{"psk modes", `{"name":"psk_key_exchange_modes","ke_modes":[0,"psk_dhe_ke"]}`,
			&utls.PSKKeyExchangeModesExtension{Modes: []byte{0, 1}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s utls.ClientHelloSpec
			spec := `{"cipher_suites":["TLS_AES_128_GCM_SHA256"],"compression_methods":["NULL"],"extensions":[` + tc.ext + `]}`
			if err := json.Unmarshal([]byte(spec), &s); err != nil {
				t.Fatal(err)
			}
			if len(s.Extensions) != 1 || !reflect.DeepEqual(s.Extensions[0], tc.want) {
				t.Fatalf("got %+v, want %+v", s.Extensions, tc.want)
			}
		})
	}
	t.Run("ciphers by number", func(t *testing.T) {
		var s utls.ClientHelloSpec
		if err := json.Unmarshal([]byte(`{"cipher_suites":[4865,4866],"compression_methods":["NULL"],"extensions":[]}`), &s); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(s.CipherSuites, []uint16{4865, 4866}) {
			t.Fatal(s.CipherSuites)
		}
	})
}

func TestJSONCodecMixedProfile(t *testing.T) {
	var p Profile
	if err := json.Unmarshal([]byte(`{"tls":{"permute_extensions":false,"client_hello_spec":{
		"cipher_suites":["GREASE",4865,"TLS_AES_256_GCM_SHA384",65535,4865],
		"compression_methods":[0,"NULL",255],
		"extensions":[
			{"name":"supported_groups","named_group_list":[2570,"x25519",4588]},
			{"name":"key_share","client_shares":[{"group":"GREASE","key_exchange":[0]},{"group":29,"key_exchange":[1,2]}]},
			{"name":"supported_versions","versions":["TLS 1.3",771]},
			{"name":"compress_certificate","algorithms":[2,"zlib"]}
		]}}}`), &p); err != nil {
		t.Fatal(err)
	}
	s, err := BuildSpec(&p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.CipherSuites, []uint16{utls.GREASE_PLACEHOLDER, 4865, 4866, 65535, 4865}) || !slices.Equal(s.CompressionMethods, []byte{0, 0, 255}) {
		t.Fatalf("ciphers %v, compression %v", s.CipherSuites, s.CompressionMethods)
	}
	want := []utls.TLSExtension{
		&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.GREASE_PLACEHOLDER, 29, 4588}},
		&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.GREASE_PLACEHOLDER, Data: []byte{0}}, {Group: 29, Data: []byte{1, 2}}}},
		&utls.SupportedVersionsExtension{Versions: []uint16{772, 771}},
		&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{2, 1}},
	}
	if !reflect.DeepEqual(s.Extensions, want) {
		t.Fatalf("got %#v, want %#v", s.Extensions, want)
	}
}

func TestJSONCodecInvalidIDs(t *testing.T) {
	for _, raw := range []string{"-1", "65536", "1.5", "1e2", "null", "true", "{}", "[]", `"4865"`, `"missing"`} {
		var s utls.ClientHelloSpec
		if err := json.Unmarshal([]byte(`{"cipher_suites":[4865,`+raw+`],"compression_methods":[0],"extensions":[]}`), &s); err == nil {
			t.Errorf("accepted cipher %s", raw)
		}
	}
	for _, ext := range []string{
		`{"name":"key_share","client_shares":[{"group":null}]}`,
		`{"name":"key_share","client_shares":[{}]}`,
		`{"name":"psk_key_exchange_modes","ke_modes":[256]}`,
		`{"name":"supported_groups","named_group_list":[-1]}`,
		`{"name":"supported_versions","versions":[768]}`,
		`{"name":"supported_versions","versions":["SSL 3.0"]}`,
		`{"name":"compress_certificate","algorithms":[65536]}`,
		`{"name":"signature_algorithms","supported_signature_algorithms":[null]}`,
	} {
		var s utls.ClientHelloSpec
		if err := json.Unmarshal([]byte(`{"cipher_suites":[4865],"compression_methods":[0],"extensions":[`+ext+`]}`), &s); err == nil {
			t.Errorf("accepted %s", ext)
		}
	}
}

func TestJSONCodecMissingLists(t *testing.T) {
	for _, spec := range []string{
		`{"compression_methods":[0],"extensions":[]}`,
		`{"cipher_suites":[4865],"compression_methods":null,"extensions":[]}`,
		`{"cipher_suites":[4865],"compression_methods":[0]}`,
	} {
		var s utls.ClientHelloSpec
		if err := json.Unmarshal([]byte(spec), &s); err == nil {
			t.Errorf("accepted incomplete spec %s", spec)
		}
	}
}
