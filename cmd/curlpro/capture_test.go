package main

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/curlpro/curlpro/internal/profile"
)

// A delta written by capture keeps the hello it captured: the declined
// wrapper's own tls field once hid it, and the delta inherited the parent's.
func TestADeltaKeepsItsHello(t *testing.T) {
	if _, err := os.Stat("../../profiles/chrome-156-windows.json"); err != nil {
		t.Skip(err)
	}
	p := &profile.Profile{Name: "chrome-999-windows", BasedOn: "chrome-156-windows"}
	p.TLS.RawClientHello = "AAAA"
	p.TLS.TrustAnchors = []string{"0a0b"}
	out, err := declineInherited(p, "chrome-156-windows", "../../profiles")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var tls struct {
		Raw string `json:"raw_client_hello"`
	}
	if err := json.Unmarshal(m["tls"], &tls); err != nil || tls.Raw != "AAAA" {
		t.Errorf("tls %s (%v)", m["tls"], err)
	}
}

// A header the parent never sends -- Brave's Sec-GPC on Chrome's order -- does
// not throw the parent's positions away: it goes in after the header sent
// before it, and the slots the stand never sees (cache-control, referer, the
// conditional headers) stay where the parent has them.
func TestANewHeaderKeepsTheParentsOrder(t *testing.T) {
	hp := func(kv ...string) []profile.HeaderPair {
		var out []profile.HeaderPair
		for i := 0; i < len(kv); i += 2 {
			out = append(out, profile.HeaderPair{Key: kv[i], Value: kv[i+1]})
		}
		return out
	}
	parent := hp("cache-control", "", "sec-ch-ua", "158", "user-agent", "", "accept", "text/html",
		"sec-fetch-site", "none", "referer", "", "accept-language", "ru", "if-none-match", "", "priority", "u=0, i")
	captured := hp("sec-ch-ua", "brave", "user-agent", "", "accept", "text/html", "sec-gpc", "1",
		"sec-fetch-site", "none", "accept-language", "ru;q=0.6", "priority", "u=0, i")
	if !agreesWith(captured, parent) {
		t.Fatal("a header the parent lacks made the orders disagree")
	}
	want := hp("cache-control", "", "sec-ch-ua", "brave", "user-agent", "", "accept", "text/html", "sec-gpc", "1",
		"sec-fetch-site", "none", "referer", "", "accept-language", "ru;q=0.6", "if-none-match", "", "priority", "u=0, i")
	if got := withValues(parent, captured); !reflect.DeepEqual(got, want) {
		t.Errorf("\n got  %v\n want %v", got, want)
	}
	if got := newHeaders(captured, parent); !reflect.DeepEqual(got, []string{"sec-gpc"}) {
		t.Errorf("new headers %v", got)
	}
	// Two of the parent's headers the other way round still disagree.
	swapped := hp("accept", "text/html", "user-agent", "")
	if agreesWith(swapped, parent) {
		t.Error("a swapped pair agreed with the parent")
	}
	// Nothing of the parent's seen: no agreement to keep.
	if agreesWith(hp("x-only", "1"), parent) {
		t.Error("a capture with none of the parent's headers agreed with it")
	}
}

// The echo-server lists the priority block of the request's HEADERS frame
// under the request's stream, and that stream is the browser's first: until
// 0.41 only stream 1 was looked for, and a captured Firefox — which opens on
// 3 — lost both its weight (issues-5) and its stream (issues-6). A frame
// without a block is recorded as that: absent, fhttp would send Chrome's.
func TestTheSamplesGiveTheRequestsStreamAndWeight(t *testing.T) {
	var samples []echoDetail
	for _, name := range []string{"sample-01.json", "sample-02.json"} {
		raw, err := os.ReadFile("../../capture/samples/chrome-151-windows/" + name)
		if err != nil {
			t.Skip(err)
		}
		var d echoDetail
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		samples = append(samples, d)
	}
	build := func(stream uint32, weight uint16, exclusive, block bool) profile.HTTP2Spec {
		t.Helper()
		pr := samples[0].Metadata.HTTP2Frames.Priorities[:0:0]
		if block {
			pr = append(pr, samples[0].Metadata.HTTP2Frames.Priorities[0])
			pr[0].StreamId, pr[0].Weight, pr[0].Exclusive = stream, weight, exclusive
		}
		edited := append([]echoDetail(nil), samples...)
		edited[0].Metadata.HTTP2Frames.Priorities = pr
		p, err := buildProfile("x-1-windows", edited)
		if err != nil {
			t.Fatal(err)
		}
		return p.HTTP2
	}
	chrome := build(1, 255, true, true)
	if chrome.FirstStreamID != 0 || *chrome.StreamWeight != 256 || !*chrome.StreamExclusive {
		t.Errorf("Chrome's: first_stream_id %d, weight %d", chrome.FirstStreamID, *chrome.StreamWeight)
	}
	firefox := build(3, 41, false, true)
	if firefox.FirstStreamID != 3 || *firefox.StreamWeight != 42 || *firefox.StreamExclusive {
		t.Errorf("Firefox's: first_stream_id %d, weight %d", firefox.FirstStreamID, *firefox.StreamWeight)
	}
	none := build(0, 0, false, false)
	if none.FirstStreamID != 0 || none.StreamWeight == nil || *none.StreamWeight != 0 {
		t.Errorf("no block: first_stream_id %d, weight %v", none.FirstStreamID, none.StreamWeight)
	}
}
