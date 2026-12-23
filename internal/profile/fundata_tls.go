package profile

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	utls "github.com/curlpro/curlpro/third_party/utls"
	"github.com/curlpro/curlpro/third_party/utls/dicttls"
)

// FundataTLS describes negotiation preferences. Handshake keys are generated
// by uTLS. No captured keys, certificates or session tickets are imported.
type FundataTLS struct {
	MinVersion         string `json:"ssl_version"`
	MaxVersion         string `json:"ssl_version_max"`
	Ciphers            string `json:"ciphers"`
	Curves             string `json:"curves"`
	Signatures         string `json:"sig_hash_algs"`
	ECH                string `json:"ech"`
	ALPN               bool   `json:"alpn"`
	ALPS               bool   `json:"alps"`
	NewALPS            bool   `json:"tls_use_new_alps_codepoint"`
	Compression        string `json:"cert_compression"`
	Grease             bool   `json:"tls_grease"`
	Renegotiation      bool   `json:"tls_renegotiation_info"`
	StatusRequest      bool   `json:"tls_status_request"`
	SessionTicket      bool   `json:"tls_session_ticket"`
	NoTicketReuse      *bool  `json:"tls_no_session_tiket_reuse,omitempty"`
	NoTicketReuseAlias *bool  `json:"tls_no_session_ticket_reuse,omitempty"`
	Permute            bool   `json:"tls_permute_extensions"`
	SCT                bool   `json:"tls_signed_cert_timestamps"`
	EMS                bool   `json:"tls_extended_master_secret"`
	Order              string `json:"tls_extension_order"`
	KeyShares          int    `json:"tls_key_shares_limit"`
	TrustAnchors       string `json:"tls_trust_anchors_hex_data"`
	PermuteAnchors     bool   `json:"tls_permute_trust_anchors"`
}

func fundataError(field string) error { return fmt.Errorf("Fundata: invalid or unsupported %s", field) }

var fundataCipherAliases = map[string]string{
	"AES128-GCM-SHA256":             "TLS_RSA_WITH_AES_128_GCM_SHA256",
	"AES256-GCM-SHA384":             "TLS_RSA_WITH_AES_256_GCM_SHA384",
	"AES128-SHA":                    "TLS_RSA_WITH_AES_128_CBC_SHA",
	"AES256-SHA":                    "TLS_RSA_WITH_AES_256_CBC_SHA",
	"ECDHE-RSA-AES128-SHA":          "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	"ECDHE-RSA-AES256-SHA":          "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	"ECDHE-ECDSA-AES128-SHA":        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	"ECDHE-ECDSA-AES256-SHA":        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	"ECDHE-RSA-AES128-SHA256":       "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	"ECDHE-ECDSA-AES128-SHA256":     "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	"ECDHE-RSA-AES128-GCM-SHA256":   "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"ECDHE-RSA-AES256-GCM-SHA384":   "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	"ECDHE-ECDSA-AES128-GCM-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"ECDHE-ECDSA-AES256-GCM-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"ECDHE-RSA-CHACHA20-POLY1305":   "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	"ECDHE-ECDSA-CHACHA20-POLY1305": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
}

func namedNumbers(text, field string, table map[string]uint16, aliases map[string]string) ([]uint16, error) {
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ':' })
	if len(parts) == 0 || len(parts) > 256 {
		return nil, fundataError(field)
	}
	out := make([]uint16, 0, len(parts))
	for _, name := range parts {
		name = strings.TrimSpace(name)
		if alias, ok := aliases[name]; ok {
			name = alias
		}
		n, ok := table[name]
		if !ok || slices.Contains(out, n) {
			return nil, fundataError(field)
		}
		out = append(out, n)
	}
	return out, nil
}

func (f FundataTLS) build(httpVersion string) (TLSSpec, error) {
	t := TLSSpec{PermuteExtensions: &f.Permute}
	min, max := map[string]uint16{"1.2": utls.VersionTLS12, "1.3": utls.VersionTLS13}[f.MinVersion], map[string]uint16{"1.2": utls.VersionTLS12, "1.3": utls.VersionTLS13}[f.MaxVersion]
	if min == 0 || max == 0 || min > max {
		return t, fundataError("ssl_version/ssl_version_max")
	}
	t.MinVersion, t.MaxVersion = min, max
	ciphers, err := namedNumbers(f.Ciphers, "ciphers", dicttls.DictCipherSuiteNameIndexed, fundataCipherAliases)
	if err != nil {
		return t, err
	}
	for _, id := range ciphers {
		known := false
		for _, c := range append(utls.CipherSuites(), utls.InsecureCipherSuites()...) {
			if c.ID == id && !strings.Contains(c.Name, "RC4") && !strings.Contains(c.Name, "3DES") {
				known = true
			}
		}
		if !known {
			return t, fundataError("ciphers")
		}
	}
	groups, err := namedNumbers(f.Curves, "curves", map[string]uint16{
		"X25519": 29, "P-256": 23, "P-384": 24, "P-521": 25, "secp256r1": 23, "secp384r1": 24, "secp521r1": 25,
		"X25519MLKEM768": 4588, "X25519Kyber768Draft00": 25497,
	}, nil)
	if err != nil {
		return t, err
	}
	sigTable := make(map[string]uint16, len(dicttls.DictSignatureSchemeNameIndexed)+3)
	for k, v := range dicttls.DictSignatureSchemeNameIndexed {
		sigTable[k] = v
	}
	sigTable["mldsa44"] = uint16(utls.MLDSA44)
	sigTable["mldsa65"] = uint16(utls.MLDSA65)
	sigTable["mldsa87"] = uint16(utls.MLDSA87)
	sigs, err := namedNumbers(f.Signatures, "sig_hash_algs", sigTable, nil)
	if err != nil {
		return t, err
	}
	if f.NoTicketReuse != nil && f.NoTicketReuseAlias != nil {
		return t, fundataError("tls_no_session_tiket_reuse")
	}
	t.ResumeOmitsSessionTicket = f.NoTicketReuse
	if t.ResumeOmitsSessionTicket == nil {
		t.ResumeOmitsSessionTicket = f.NoTicketReuseAlias
	}
	t.CipherSuites = ciphers
	if f.Grease {
		t.CipherSuites = append([]uint16{GreaseValue}, ciphers...)
		groups = append([]uint16{GreaseValue}, groups...)
	}
	extensions := map[int]Extension{
		0: {Type: "server_name"}, 10: {Type: "supported_groups", Groups: groups},
		11: {Type: "ec_point_formats", Formats: []uint8{0}}, 13: {Type: "signature_algorithms", Algorithms: sigs},
	}
	flags := map[int]bool{65281: f.Renegotiation, 5: f.StatusRequest, 18: f.SCT, 23: f.EMS, 35: f.SessionTicket}
	for id, enabled := range flags {
		if enabled {
			for typ, n := range extensionIDs {
				if n == id {
					extensions[id] = Extension{Type: typ}
				}
			}
		}
	}
	if f.ALPN {
		protos := []string{"http/1.1"}
		if httpVersion == "2" {
			protos = []string{"h2", "http/1.1"}
		}
		extensions[16] = Extension{Type: "application_layer_protocol_negotiation", ALPN: protos}
	}
	if f.ALPS {
		if !f.ALPN || httpVersion != "2" {
			return t, fundataError("alps")
		}
		id, typ := 17513, "application_settings"
		if f.NewALPS {
			id, typ = 17613, "application_settings_new"
		}
		extensions[id] = Extension{Type: typ, ALPN: []string{"h2"}}
	}
	if f.Compression != "" {
		alg, err := namedNumbers(f.Compression, "cert_compression", map[string]uint16{"zlib": 1, "brotli": 2, "zstd": 3}, nil)
		if err != nil {
			return t, err
		}
		extensions[27] = Extension{Type: "compress_certificate", Algorithms: alg}
	}
	switch f.ECH {
	case "", "false", "off":
		t.ECHMode = "off"
	case "grease":
		t.ECHMode = "grease"
	case "attempt", "true":
		t.ECHMode = "attempt"
	case "hard":
		t.ECHMode = "hard"
	default:
		return t, fundataError("ech")
	}
	if t.ECHMode != "off" {
		if max != utls.VersionTLS13 {
			return t, fundataError("ech")
		}
		extensions[65037] = Extension{Type: "encrypted_client_hello"}
	}
	if max == utls.VersionTLS13 {
		versions := []uint16{utls.VersionTLS13}
		if min == utls.VersionTLS12 {
			versions = append(versions, utls.VersionTLS12)
		}
		if f.Grease {
			versions = append([]uint16{GreaseValue}, versions...)
		}
		extensions[43] = Extension{Type: "supported_versions", Versions: versions}
		if f.KeyShares < 1 || f.KeyShares > len(groups) || f.Grease && f.KeyShares < 2 {
			return t, fundataError("tls_key_shares_limit")
		}
		extensions[51] = Extension{Type: "key_share", Groups: slices.Clone(groups[:f.KeyShares])}
		extensions[45] = Extension{Type: "psk_key_exchange_modes", Modes: []uint8{1}}
	} else if f.KeyShares != 0 {
		return t, fundataError("tls_key_shares_limit")
	}
	if f.TrustAnchors != "" {
		raw, e := hex.DecodeString(f.TrustAnchors)
		if e != nil || len(raw) < 3 || int(binary.BigEndian.Uint16(raw)) != len(raw)-2 {
			return t, fundataError("tls_trust_anchors_hex_data")
		}
		ids := parseTrustAnchors(raw)
		encoded, e := buildTrustAnchors(ids)
		if e != nil || !bytes.Equal(raw, encoded.(*utls.GenericExtension).Data) {
			return t, fundataError("tls_trust_anchors_hex_data")
		}
		t.TrustAnchors = ids
		if f.PermuteAnchors {
			t.TrustAnchorsOrder = TrustAnchorsPerProcess
		}
		extensions[TrustAnchorsID] = Extension{Type: "trust_anchors"}
	} else if f.PermuteAnchors {
		return t, fundataError("tls_permute_trust_anchors")
	}
	order := []int{0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513, 17613, TrustAnchorsID, 65037}
	if f.Order != "" {
		order = nil
		for _, part := range strings.Split(f.Order, "-") {
			n, e := strconv.ParseUint(strings.TrimSpace(part), 10, 16)
			if e != nil || slices.Contains(order, int(n)) {
				return t, fundataError("tls_extension_order")
			}
			if _, ok := extensions[int(n)]; !ok {
				return t, fundataError("tls_extension_order")
			}
			order = append(order, int(n))
		}
		if len(order) != len(extensions) {
			return t, fundataError("tls_extension_order")
		}
	}
	if f.Grease {
		t.Extensions = append(t.Extensions, Extension{Type: "GREASE"})
	}
	for _, id := range order {
		if e, ok := extensions[id]; ok {
			t.Extensions = append(t.Extensions, e)
		}
	}
	if f.Grease {
		t.Extensions = append(t.Extensions, Extension{Type: "GREASE"})
	}
	return t, nil
}
