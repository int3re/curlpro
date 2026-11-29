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
