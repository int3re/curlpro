package client

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	xhpack "golang.org/x/net/http2/hpack"
)

// standPriority is a captured request with the priority block of its HTTP/2
// HEADERS frame (hcapture records it since 2026-12-07).
type standPriority struct {
	standRecord
	H2Priority *struct {
		Flag      bool   `json:"flag"`
		Weight    int    `json:"weight"`
		DependsOn uint32 `json:"depends_on"`
		Exclusive bool   `json:"exclusive"`
	} `json:"h2_priority"`
}

// Every request the browser made on the hcapture -subres page is rebuilt
// from what a caller would say, and the priority its HEADERS frame gets is
// the browser's: Firefox weighs by the loader (42 a document, 22 a fetch, 12
// an image…), never exclusive; Chrome by the urgency of its priority header,
// exclusive. Chrome's concurrent streams also hang off the newest open one,
// which is not reproduced: their weight and exclusivity are checked, the
// parent only where the browser's was the root.
func TestStreamPriorityReplaysStand(t *testing.T) {
	const index = "https://www.a.localhost:8443/sub/index.html"
	for _, tc := range []struct{ profile, capture string }{
		{"chrome-158-windows", "chrome-158-h2.json"},
		{"firefox-161-windows", "firefox-161-h2.json"},
	} {
		t.Run(tc.capture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "capture", "subres", tc.capture))
			if err != nil {
				t.Fatal(err)
			}
			var recs []standPriority
			if err := json.Unmarshal(raw, &recs); err != nil {
				t.Fatal(err)
			}
			sort.SliceStable(recs, func(i, j int) bool { return recs[i].At < recs[j].At })
			s := auditSessionProfile(t, tc.profile, Options{DefaultHeaders: true, Cookies: true})
			checked := 0
			for _, rec := range recs {
				if rec.H2Priority == nil {
					t.Fatalf("%s %s: no h2_priority — a capture from before hcapture recorded it", rec.Method, rec.Path)
				}
				path := rec.Path
				if i := strings.IndexByte(path, '?'); i >= 0 {
					path = path[:i]
				}
				r := &Request{Method: rec.Method, URL: "https://" + rec.Host + rec.Path}
				_, vals := standHeaders(rec.standRecord, false)
				if k, ok := standKinds[path]; ok {
					r.Resource, r.CrossOrigin = k[0], k[1]
				} else if creds, ok := standFetch(path); ok {
					r.Mode, r.Credentials = ModeFetch, creds
				} else if path == "/sub/index.html" || path == "/sub/next.html" {
					r.Mode = ModeNavigate
				} else {
					continue
				}
				if ct := vals["content-type"]; ct != "" {
					r.Headers = map[string]string{"content-type": ct}
					r.Body = []byte("x=1")
				}
				r.Page = strPtr(index)
				u, _ := url.Parse(r.URL)
				tpl := s.templateAt(r, u)
				built := s.buildHeadersWith(r, u, rec.Host, s.http1Order(false, tpl), tpl)
				prio := ""
				for _, h := range built {
					if strings.EqualFold(h.Key, "priority") {
						prio = h.Value
					}
				}
				if prio != vals["priority"] {
					t.Errorf("%s %s: priority header %q, the browser sent %q", rec.Method, rec.Path, prio, vals["priority"])
					continue
				}
				want := rec.H2Priority
				p, ok := s.streamPriority(r, prio)
				if !ok {
					t.Errorf("%s %s (%s%s): no per-request priority; the browser sent weight %d",
						rec.Method, rec.Path, r.Resource, r.Mode, want.Weight)
					continue
				}
				if !want.Flag || int(p.Weight)+1 != want.Weight || p.Exclusive != want.Exclusive ||
					(want.DependsOn == 0 && p.StreamDep != 0) {
					t.Errorf("%s %s (%s%s): weight %d exclusive %v, the browser's weight %d exclusive %v",
						rec.Method, rec.Path, r.Resource, r.Mode, int(p.Weight)+1, p.Exclusive, want.Weight, want.Exclusive)
				}
				checked++
			}
			if checked < 70 {
				t.Fatalf("only %d requests checked", checked)
			}
		})
	}
}

// The weight reaches the wire: read off the HEADERS frames a server got, a
// navigation, a fetch and an image per family, and a caller's own priority
// over the profile's.
func TestTheHeadersFrameCarriesTheRequestsPriority(t *testing.T) {
	got := make(chan xhttp2.PriorityParam, 1)
	has := make(chan bool, 1)
	addr := startH2Answer(t, func(fr *xhttp2.Framer, f *xhttp2.MetaHeadersFrame) bool {
		got <- f.Priority
		has <- f.HasPriority()
		var hb bytes.Buffer
		_ = xhpack.NewEncoder(&hb).WriteField(xhpack.HeaderField{Name: ":status", Value: "204"})
		_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: hb.Bytes(),
			EndStream: true, EndHeaders: true})
		return false
	})
	base := "https://localhost:" + portOf(t, addr)
	type want struct {
		weight    int
		exclusive bool
	}
	for _, tc := range []struct {
		profile string
		req     Request
		want    want
	}{
		{"firefox-161-windows", Request{Mode: ModeNavigate}, want{42, false}},
		{"firefox-161-windows", Request{Mode: ModeFetch}, want{22, false}},
		{"firefox-161-windows", Request{Resource: "image"}, want{12, false}},
		{"firefox-161-windows", Request{Resource: "font"}, want{32, false}},
		// Before 156 a Firefox profile has no resources: a navigation and a fetch.
		{"firefox-144-windows", Request{Mode: ModeFetch}, want{22, false}},
		{"firefox-144-windows", Request{Mode: ModeNavigate}, want{42, false}},
		{"chrome-158-windows", Request{Mode: ModeNavigate}, want{256, true}},
		{"chrome-158-windows", Request{Mode: ModeFetch}, want{220, true}},
		{"chrome-158-windows", Request{Resource: "image"}, want{147, true}},
		{"chrome-158-windows", Request{Resource: "script-body"}, want{183, true}},
		// A caller's priority — a proxy relaying its client's — stands.
		{"firefox-161-windows", Request{Mode: ModeFetch, H2Priority: &H2Priority{Weight: 7}}, want{7, false}},
		// A Chrome that writes no priority header keeps its one weight.
		{"chrome-116-windows", Request{Mode: ModeFetch}, want{256, true}},
	} {
		s, err := New(auditProfile(t, tc.profile), Options{DefaultHeaders: true, InsecureSkipVerify: true,
			Timeout: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		r := tc.req
		r.Method, r.URL = "GET", base+"/x"
		page := base + "/"
		r.Page = &page
		if _, err := s.Do(&r); err != nil {
			t.Fatalf("%s %s%s: %v", tc.profile, r.Resource, r.Mode, err)
		}
		p, flag := <-got, <-has
		if !flag || int(p.Weight)+1 != tc.want.weight || p.Exclusive != tc.want.exclusive || p.StreamDep != 0 {
			t.Errorf("%s %s%s: priority flag %v weight %d exclusive %v on %d; the browser's weight %d exclusive %v on 0",
				tc.profile, r.Resource, r.Mode, flag, int(p.Weight)+1, p.Exclusive, p.StreamDep, tc.want.weight, tc.want.exclusive)
		}
		s.Close()
	}
}

func TestUrgencyReadsRFC9218(t *testing.T) {
	for in, want := range map[string]int{"u=0, i": 0, "u=1": 1, "i": 3, "": 3, "u=4, i": 4, "i, u=5": 5, "u=9": 3} {
		if got := urgency(in); got != want {
			t.Errorf("urgency(%q) = %d, want %d", in, got, want)
		}
	}
}
