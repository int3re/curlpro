package profile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	utls "github.com/curlpro/curlpro/third_party/utls"
)

// helloExtensions builds the profile's hello and returns its extensions,
// type to payload, in the order sent.
func helloExtensions(t *testing.T, raw string) map[uint16][]byte {
	t.Helper()
	r := NewRegistry()
	if err := r.Register([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	p, err := r.Resolve("form")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := BuildSpec(p)
	if err != nil {
		t.Fatal(err)
	}
	uc := utls.UClient(nil, &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}, utls.HelloCustom)
	if err := uc.ApplyPreset(spec); err != nil {
		t.Fatal(err)
	}
	if err := uc.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	b := uc.HandshakeState.Hello.Raw
	// type(1) length(3) version(2) random(32), then the session id, the
	// suites and the compression methods, each behind its length.
	i := 4 + 2 + 32
	i += 1 + int(b[i])
	i += 2 + int(binary.BigEndian.Uint16(b[i:]))
	i += 1 + int(b[i])
	end := i + 2 + int(binary.BigEndian.Uint16(b[i:]))
	out := map[uint16][]byte{}
	for i += 2; i < end; {
		typ, n := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		out[typ] = b[i+4 : i+4+n]
		i += 4 + n
	}
	return out
}

const shortHello = `{"name":"form","headers":{},"tls":{"permute_extensions":false,
	"cipher_suites":[49195,49199],"extensions":[
	{"type":"server_name"},{"type":"supported_groups","groups":[29,23]},
	{"type":"ec_point_formats","formats":"AA=="},
	{"type":"signature_algorithms","algorithms":[1027,2052]},%s]}}`

// tls-client's ConfirmedAndroid2 pads every hello (WillPad: true): below 256
// bytes, where BoringSSL's rule sends no padding, the extension goes out
// empty. Without "always" a short hello carries none.
func TestPaddingAlwaysSendsAnEmptyExtension(t *testing.T) {
	plain := helloExtensions(t, strings.Replace(shortHello, "%s", `{"type":"padding"}`, 1))
	if _, ok := plain[0x0015]; ok {
		t.Fatalf("a short hello carries BoringSSL padding")
	}
	always := helloExtensions(t, strings.Replace(shortHello, "%s", `{"type":"padding","always":true}`, 1))
	pad, ok := always[0x0015]
	if !ok {
		t.Fatalf("\"always\": the padding extension is missing")
	}
	if len(pad) != 0 {
		t.Errorf("a short hello's padding carries %d bytes", len(pad))
	}
}

// An ALPS extension with an explicit empty list names no protocol
// (tls-client's MeshAndroid); a missing list is still refused.
func TestALPSWithAnEmptyListIsExplicit(t *testing.T) {
	exts := helloExtensions(t, strings.Replace(shortHello, "%s", `{"type":"application_settings","alpn":[]}`, 1))
	alps, ok := exts[17513]
	if !ok {
		t.Fatalf("ALPS is missing")
	}
	if len(alps) != 2 || alps[0] != 0 || alps[1] != 0 {
		t.Errorf("ALPS payload %x, want an empty list", alps)
	}
	r := NewRegistry()
	err := r.Register([]byte(strings.Replace(shortHello, "%s", `{"type":"application_settings"}`, 1)))
	if err == nil {
		if _, err = r.Resolve("form"); err == nil {
			p, _ := r.Resolve("form")
			_, err = BuildSpec(p)
		}
	}
	if err == nil || !strings.Contains(err.Error(), "alpn") {
		t.Errorf("ALPS without a list: %v", err)
	}
}

// A delta's own hello carries nothing of what the parent said about its
// hello: a phone's hello without 0xCA34 under a parent with trust anchors
// builds (it failed: "trust_anchors is set, but extension 0xca34 is
// missing"), and the parent's signature algorithms do not overwrite its own.
func TestOwnHelloForgetsTheParentsHelloFields(t *testing.T) {
	reg := NewRegistry()
	if err := reg.LoadFS(os.DirFS(filepath.Join("..", "..", "profiles")), "."); err != nil {
		t.Fatal(err)
	}
	brave, err := reg.Resolve("brave-1.98-windows")
	if err != nil {
		t.Fatal(err)
	}
	parent, _ := reg.Resolve("chrome-156-windows")
	if len(parent.TLS.TrustAnchors) == 0 {
		t.Fatal("the parent was meant to carry trust anchors")
	}
	live := `{"name":"live-phone","based_on":"chrome-156-windows","tls":{"raw_client_hello":"` +
		brave.TLS.RawClientHello + `"}}`
	if err := reg.Register([]byte(live)); err != nil {
		t.Fatal(err)
	}
	p, err := reg.Resolve("live-phone")
	if err != nil {
		t.Fatal(err)
	}
	if p.TLS.TrustAnchors != nil || p.TLS.SignatureAlgorithms != nil {
		t.Errorf("inherited: trust anchors %d, sigalgs %v", len(p.TLS.TrustAnchors), p.TLS.SignatureAlgorithms)
	}
	if _, err := BuildSpec(p); err != nil {
		t.Fatalf("the delta's own hello did not build: %v", err)
	}
	// Its own settings still apply on top of its own hello.
	own := `{"name":"live-phone-2","based_on":"chrome-156-windows","tls":{"raw_client_hello":"` +
		brave.TLS.RawClientHello + `","signature_algorithms":[1027,2052]}}`
	if err := reg.Register([]byte(own)); err != nil {
		t.Fatal(err)
	}
	p2, _ := reg.Resolve("live-phone-2")
	if len(p2.TLS.SignatureAlgorithms) != 2 {
		t.Errorf("the delta's own sigalgs: %v", p2.TLS.SignatureAlgorithms)
	}
}

func TestPriorityFramesAreChecked(t *testing.T) {
	r := NewRegistry()
	if err := r.LoadFS(os.DirFS("../../profiles"), "."); err != nil {
		t.Fatal(err)
	}
	base, err := r.Resolve("firefox-159-windows")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		frames []PriorityFrame
		ok     bool
	}{
		{[]PriorityFrame{{StreamID: 3, Weight: 201}, {StreamID: 5, Weight: 256, DependsOn: 3}}, true},
		{[]PriorityFrame{{StreamID: 4, Weight: 1}}, false},
		{[]PriorityFrame{{StreamID: 5, Weight: 1}, {StreamID: 3, Weight: 1}}, false},
		{[]PriorityFrame{{StreamID: 3, Weight: 0}}, false},
		{[]PriorityFrame{{StreamID: 3, Weight: 257}}, false},
		{[]PriorityFrame{{StreamID: 3, Weight: 1, DependsOn: 3}}, false},
	} {
		p := *base
		p.HTTP2.PriorityFrames = c.frames
		if err := p.validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.frames, err)
		}
	}
	// The stream the count starts on: odd, and no later than where the
	// transport puts the first request after PRIORITY frames — right after
	// the last of them.
	tree := []PriorityFrame{{StreamID: 3, Weight: 201}, {StreamID: 13, Weight: 241}}
	for _, c := range []struct {
		id     uint32
		frames []PriorityFrame
		first  uint32 // FirstStream when the profile is valid
	}{
		{0, nil, 1}, {1, nil, 1}, {3, nil, 3}, {15, nil, 15},
		{2, nil, 0}, {1 << 31, nil, 0}, {1<<31 + 1, nil, 0},
		{0, tree, 15}, {3, tree, 15}, {15, tree, 15}, {17, tree, 0},
	} {
		p := *base
		p.HTTP2.FirstStreamID, p.HTTP2.PriorityFrames = c.id, c.frames
		err := p.validate()
		if (err == nil) != (c.first != 0) {
			t.Errorf("first_stream_id %d with %d PRIORITY frames: %v", c.id, len(c.frames), err)
		}
		if err == nil && p.HTTP2.FirstStream() != c.first {
			t.Errorf("first_stream_id %d with %d PRIORITY frames: the first request on %d, want %d", c.id,
				len(c.frames), p.HTTP2.FirstStream(), c.first)
		}
	}
	if base.HTTP2.FirstStreamID != 3 {
		t.Errorf("firefox-159-windows inherits first_stream_id %d down its chain, want Gecko's 3", base.HTTP2.FirstStreamID)
	}
	for v, ok := range map[string]bool{"": true, "first": true, "last": true, "scan": true, "middle": false} {
		p := *base
		p.HTTP2.HPACKNameIndex = v
		if err := p.validate(); (err == nil) != ok {
			t.Errorf("hpack_name_index %q: %v", v, err)
		}
	}
	for policy, ok := range map[string]bool{"incremental": true, "never": true, "literal": true, "never<20": true,
		"never<0": false, "never<x": false, "sometimes": false} {
		p := *base
		p.HTTP2.HPACKIndexingPolicy = map[string]string{":path": policy}
		if err := p.validate(); (err == nil) != ok {
			t.Errorf("hpack_indexing_policy %q: %v", policy, err)
		}
	}
	for v, ok := range map[string]bool{"": true, "shorter": true, "always": true, "never": false} {
		p := *base
		p.HTTP2.HPACKHuffman = v
		if err := p.validate(); (err == nil) != ok {
			t.Errorf("hpack_huffman %q: %v", v, err)
		}
	}
}
