package client

// Requests without credentials — a fetch with credentials "omit", a
// cross-origin one without "include", a CORS preflight — and what the two
// browsers keep apart for them: connections and TLS sessions.
//
// Measured on cmd/hcapture -origins (capture/anon, 2026-12-08): the page on
// www.a.localhost asks its own origin, api.a.localhost of its site and
// b.localhost of another site in every credentials mode, after each name
// was visited at the top level. Firefox 161.0.1 with and without -close,
// Chrome 158 without. The item of a field report (issues-6, 5a) that saw
// Firefox do a full handshake for its first fetch with credentials "omit".

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	stdhttp "net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	originsA     = "https://www.a.localhost"
	originsS     = "https://api.a.localhost"
	originsB     = "https://b.localhost"
	originsIndex = originsA + "/app/index.html?tab=1"
)

// originsRow is one request of an hcapture -origins run.
type originsRow struct {
	Method      string `json:"method"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	Conn        int    `json:"conn"`
	At          int64  `json:"at_ms"`
	Resumed     bool   `json:"resumed"`
	ClientHello string `json:"client_hello"`
}

// key names a request the same way on the stand and in a capture.
func (r originsRow) key() string {
	host, _, _ := strings.Cut(r.Host, ":")
	return r.Method + " " + host + r.Path
}

// retry reports a connection whose hello has no compress_certificate:
// Firefox's second try at a request (retryhello_test.go).
func (r originsRow) retry(t *testing.T) bool {
	if r.ClientHello == "" {
		return false
	}
	hello, err := base64.StdEncoding.DecodeString(r.ClientHello)
	if err != nil {
		t.Fatal(err)
	}
	return !has(extensionIDs(hello), 27)
}

func loadOrigins(t *testing.T, name string) []originsRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "capture", "anon", name))
	if err != nil {
		t.Fatal(err)
	}
	var rows []originsRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].At < rows[j].At })
	return rows
}

// originsRequest is the request a caller would make for a row of the page:
// what the page's script, its documents and its navigations asked for. ok is
// false for what the session sends by itself — a preflight, a redirect's
// next hop. seen counts the rows before this one, by key.
func originsRequest(t *testing.T, row originsRow, seen map[string]int) (*Request, bool) {
	t.Helper()
	host, _, _ := strings.Cut(row.Host, ":")
	base := "https://" + host
	r := &Request{Method: row.Method, URL: base + row.Path}
	page := func(p string) { r.Page = strPtr(p) }
	doc := map[string]string{"www.a.localhost": originsIndex, "api.a.localhost": originsS + "/prime",
		"b.localhost": originsB + "/prime"}[host]
	jsonBody := func() {
		r.Headers = map[string]string{"content-type": "application/json", "x-api-key": "v1"}
		r.Body = []byte(`{"a":1}`)
	}
	text := func() {
		r.Headers = map[string]string{"content-type": "text/plain;charset=UTF-8"}
		r.Body = []byte("a=1")
	}
	form := func() {
		r.Headers = map[string]string{"content-type": "application/x-www-form-urlencoded"}
		r.Body = []byte("a=1")
	}
	switch p := row.Path; {
	case row.Method == "OPTIONS", strings.HasSuffix(p, "-landed"), p == "/r2b-mid":
		return nil, false
	case p == "/app/index.html?tab=1":
		r.Mode = ModeNavigate
		if seen[row.key()] > 0 {
			page(originsS + "/prime") // back from the priming round
		}
	case p == "/prime":
		r.Mode = ModeNavigate
		page(map[string]string{"b.localhost": originsIndex, "api.a.localhost": originsB + "/prime"}[host])
	case p == "/favicon.ico":
		r.Resource = "icon"
		page(doc)
	case p == "/cs-img":
		r.Resource = "image"
		page(originsIndex)
	case p == "/cs-script":
		r.Resource = "script"
		page(originsIndex)
	case p == "/cs-nav":
		r.Mode = ModeNavigate
		page(originsIndex)
	case p == "/form-post":
		r.Mode = ModeNavigate
		page(originsB + "/cs-nav")
		form()
	case p == "/r3":
		r.Mode = ModeNavigate
		page(originsA + "/form-post")
		form()
	case p == "/r1", p == "/r2", p == "/r2b":
		r.Mode = ModeFetch
		page(originsIndex)
	case p == "/r4":
		r.Mode = ModeFetch
		page(originsIndex)
		text()
	default:
		_, kind, found := strings.Cut(p[1:], "-")
		if !found {
			t.Fatalf("a row the page does not explain: %s %s", row.Method, p)
		}
		r.Mode = ModeFetch
		page(originsIndex)
		switch kind {
		case "get", "xhr", "del":
		case "post":
			text()
		case "json":
			jsonBody()
		case "cred", "xhrcred":
			r.Credentials = CredentialsInclude
		case "omit":
			r.Credentials = CredentialsOmit
		case "jsoncred":
			r.Credentials = CredentialsInclude
			jsonBody()
		default:
			t.Fatalf("a row the page does not explain: %s %s", row.Method, p)
		}
	}
	return r, true
}

// originsSeen is what the test's stand saw of a request.
type originsSeen struct {
	key     string
	conn    int32
	resumed bool
}

// originsStand answers as cmd/hcapture's -origins stand does where it
// matters here — the redirects and a CORS answer that lets everything
// through — and records each request's connection.
func originsStand(t *testing.T, protos []string) (*connStand, string, func() []originsSeen) {
	t.Helper()
	caPath, cert := testPKI(t, "www.a.localhost", "api.a.localhost", "b.localhost")
	var mu sync.Mutex
	var seen []originsSeen
	st := newConnStand(t, cert, protos, func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		io.Copy(io.Discard, r.Body)
		resumed, _ := r.Context().Value(connResumedKey{}).(bool)
		mu.Lock()
		seen = append(seen, originsSeen{key: r.Method + " " + r.Host + r.URL.RequestURI(),
			conn: r.Context().Value(connIDKey{}).(int32), resumed: resumed})
		mu.Unlock()
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Method == "OPTIONS" {
			w.Header().Set("Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"))
			w.Header().Set("Access-Control-Allow-Headers", r.Header.Get("Access-Control-Request-Headers"))
			w.WriteHeader(204)
			return
		}
		switch r.URL.Path {
		case "/r1", "/r2":
			stdhttp.Redirect(w, r, originsB+r.URL.Path+"-landed", 302)
		case "/r2b":
			stdhttp.Redirect(w, r, originsS+"/r2b-mid", 302)
		case "/r2b-mid":
			stdhttp.Redirect(w, r, originsB+"/r2b-landed", 302)
		case "/r3", "/r4":
			stdhttp.Redirect(w, r, originsB+r.URL.Path+"-landed", 307)
		default:
			io.WriteString(w, "ok")
		}
	})
	return st, caPath, func() []originsSeen { mu.Lock(); defer mu.Unlock(); return append([]originsSeen(nil), seen...) }
}

func originsSession(t *testing.T, profileName, caPath string, st *connStand, opts Options) *Session {
	t.Helper()
	opts.DefaultHeaders, opts.Cookies, opts.CACert, opts.FollowRedirects = true, true, caPath, true
	opts.Resolve = map[string]string{}
	for _, h := range []string{"www.a.localhost", "api.a.localhost", "b.localhost"} {
		opts.Resolve[h] = "127.0.0.1:" + st.port
	}
	opts.Timeout = 10 * time.Second
	s, err := New(auditProfile(t, profileName), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// replayOrigins makes the page's requests in the browser's order. A
// preflight whose request the capture lacks — a -close run can lose the one
// that raced the stand's closing — still has its request made, so the
// session sends the preflight the browser sent.
func replayOrigins(t *testing.T, s *Session, rows []originsRow) {
	t.Helper()
	made := map[string]bool{}
	for _, row := range rows {
		if row.Method != "OPTIONS" {
			made[row.Host+row.Path] = true
		}
	}
	seen := map[string]int{}
	for _, row := range rows {
		if row.Method == "OPTIONS" && !made[row.Host+row.Path] {
			row.Method = "POST"
			if strings.HasSuffix(row.Path, "-del") {
				row.Method = "DELETE"
			}
		}
		r, ok := originsRequest(t, row, seen)
		seen[row.key()]++
		if !ok {
			continue
		}
		if _, err := s.Do(r); err != nil {
			t.Fatalf("%s: %v", row.key(), err)
		}
	}
}

// nth numbers equal keys in order: "GET www.a.localhost/x #1".
func nth(counts map[string]int, key string) string {
	counts[key]++
	return fmt.Sprintf("%s #%d", key, counts[key])
}

// Firefox 161.0.1's run of the page, request for request through a session
// of its profile: the requests land on connections the way the browser's
// did. Everything to the page's own origin on one connection, the fetch
// with credentials "omit" among it; everything to the sibling on the one
// its top-level visit opened; and to the other site two — the one of its
// top-level visit, and one the page's first request without credentials
// opened under the page's site, which the credentialed ones then rode.
func TestConnectionsReplayFirefoxOnTheOriginsPage(t *testing.T) {
	rows := loadOrigins(t, "firefox-161-origins.json")
	st, caPath, seen := originsStand(t, []string{"h2"})
	replayOrigins(t, originsSession(t, "firefox-161-windows", caPath, st, Options{}), rows)

	ours := map[string]int32{}
	counts := map[string]int{}
	for _, r := range seen() {
		ours[nth(counts, r.key)] = r.conn
	}
	theirs, mine := map[int]int32{}, map[int32]int{}
	counts = map[string]int{}
	compared := 0
	for _, row := range rows {
		k := nth(counts, row.key())
		conn, ok := ours[k]
		if !ok {
			t.Errorf("%s: the browser made it and the session did not", k)
			continue
		}
		compared++
		if want, ok := theirs[row.Conn]; ok && want != conn {
			t.Errorf("%s: on the browser's connection %d, whose other requests went on ours %d; this one on %d",
				k, row.Conn, want, conn)
		}
		if want, ok := mine[conn]; ok && want != row.Conn {
			t.Errorf("%s: on our connection %d, which carries the browser's connection %d; the browser sent it on %d",
				k, conn, want, row.Conn)
		}
		theirs[row.Conn], mine[conn] = conn, row.Conn
	}
	if compared < 50 || len(theirs) != 4 {
		t.Errorf("%d requests compared over %d of the browser's connections", compared, len(theirs))
	}
}

// The same page with every connection closed after its answer (hcapture
// -close): each request's connection resumes a TLS session or does not, as
// the browser's did. Its first request without credentials to a host is a
// full handshake while credentialed tickets for the host lie ready, and its
// first credentialed request to the other site under the page is one too,
// after a dozen anonymous ones there and a top-level visit. The browser's
// retries — a hello without compress_certificate — are left out: they come
// of the stand's closing racing the browser's next request, which a session
// that waits for each answer never meets (retryhello_test.go has them).
func TestTicketsReplayFirefoxOnTheOriginsPage(t *testing.T) {
	rows := loadOrigins(t, "firefox-161-origins-close.json")
	st, caPath, seen := originsStand(t, []string{"http/1.1"})
	replayOrigins(t, originsSession(t, "firefox-161-windows", caPath, st,
		Options{Resume: true, DisableKeepAlive: true}), rows)

	ours := map[string]bool{}
	counts := map[string]int{}
	for _, r := range seen() {
		ours[nth(counts, r.key)] = r.resumed
	}
	counts = map[string]int{}
	compared, full := 0, 0
	for _, row := range rows {
		if row.retry(t) {
			continue
		}
		k := nth(counts, row.key())
		got, ok := ours[k]
		if !ok {
			t.Errorf("%s: the browser made it and the session did not", k)
			continue
		}
		compared++
		if !row.Resumed {
			full++
		}
		if got != row.Resumed {
			t.Errorf("%s: resumed %v, the browser's connection %v", k, got, row.Resumed)
		}
	}
	// The first to each of the three names, and the four the partitions
	// cost: without credentials to each name, and credentialed to the other
	// site under the page.
	if compared < 45 || full != 7 {
		t.Errorf("%d requests compared, %d full handshakes among the browser's", compared, full)
	}
}

// Chrome 158's run of the page, read with the session's own keys: no
// connection of the browser's carried requests of two credentials kinds or
// of two top-level sites, and its first connection of each kind to a name
// was a full handshake — a session resumed only on the top-level visit to
// the other site, whose ticket the first visit had left.
func TestChromeKeepsItsKeysApartOnTheOriginsPage(t *testing.T) {
	rows := loadOrigins(t, "chrome-158-origins.json")
	st, caPath, _ := originsStand(t, []string{"h2"})
	s := originsSession(t, "chrome-158-windows", caPath, st, Options{})
	type key struct {
		anon bool
		site string
	}
	conns := map[int]key{}
	seen := map[string]int{}
	checked := 0
	for _, row := range rows {
		r, ok := originsRequest(t, row, seen)
		seen[row.key()]++
		if !ok {
			continue
		}
		u, err := parseURL(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		spec := s.partition(s.newDialSpec(u, "", false), r, u)
		k := key{spec.anon, spec.site}
		if row.ClientHello != "" {
			// A new connection of the browser's: resumed only where a
			// ticket of the same key could have been.
			if resumed := has(extensionIDsOf(t, row.ClientHello), 41); resumed && k.anon {
				t.Errorf("%s: the browser resumed on its first connection without credentials", row.key())
			}
		}
		if have, ok := conns[row.Conn]; ok && have != k {
			t.Errorf("%s: on the browser's connection %d with requests keyed %+v, keyed %+v here", row.key(), row.Conn,
				have, k)
		}
		conns[row.Conn] = k
		checked++
	}
	if checked < 40 {
		t.Errorf("only %d requests read", checked)
	}
}

func extensionIDsOf(t *testing.T, hello string) []uint16 {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(hello)
	if err != nil {
		t.Fatal(err)
	}
	return extensionIDs(raw)
}

// A session's tickets are kept by top-level site and by credentials kind,
// in both families: a connection resumes only with a ticket a connection of
// its own key was issued. Safari's family, where nothing is measured, keeps
// one cache as before.
func TestTicketsArePartitioned(t *testing.T) {
	fetch := func(url, page, creds string) *Request {
		return &Request{Method: "GET", URL: url, Mode: ModeFetch, Page: strPtr(page), Credentials: creds}
	}
	const shop, other = "https://www.shop.example/", "https://news.example/"
	for _, tc := range []struct {
		profile string
		want    []bool // resumed, request by request
	}{
		{"firefox-159-windows", []bool{false, true, false, true, false, true}},
		{"chrome-158-windows", []bool{false, true, false, true, false, true}},
		{"safari-26.0.1-macos", []bool{false, true, true, true, true, true}},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			url, samples := resumeStand(t)
			s, err := New(auditProfile(t, tc.profile), Options{DefaultHeaders: true, ForceHTTP1: true,
				InsecureSkipVerify: true, Resume: true, DisableKeepAlive: true, Timeout: 10 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			for _, r := range []*Request{
				fetch(url, shop, CredentialsInclude),
				fetch(url, shop, CredentialsInclude),
				fetch(url, shop, CredentialsOmit), // the first without credentials
				fetch(url, shop, CredentialsOmit),
				fetch(url, other, CredentialsInclude), // the first under another site
				fetch(url, shop, CredentialsInclude),
			} {
				if _, err := s.Do(r); err != nil {
					t.Fatal(err)
				}
			}
			var got []bool
			for _, h := range samples() {
				got = append(got, h.resumed)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("resumed %v, want %v", got, tc.want)
			}
		})
	}
}

// A preflight goes without credentials whatever the request's mode: on a
// session with credentials "include" Chrome's OPTIONS for a credentialed
// POST came on its connection for requests without cookies, and Firefox's
// preflight is always anonymous. In Firefox the request itself then opens a
// connection of its own — the preflight's has seen one request and is not
// experienced — which is the pair of connections a field report counted at
// a storefront (issues-6: every OPTIONS on one, every credentialed GET on
// the other).
func TestAPreflightGoesWithoutCredentials(t *testing.T) {
	for _, profileName := range []string{"chrome-158-windows", "firefox-159-windows"} {
		t.Run(profileName, func(t *testing.T) {
			st, caPath, seen := originsStand(t, []string{"h2"})
			s := originsSession(t, profileName, caPath, st, Options{Credentials: CredentialsInclude})
			for i := 0; i < 3; i++ {
				_, err := s.Do(&Request{Method: "POST", URL: fmt.Sprintf("%s/api/%d", originsS, i), Mode: ModeFetch,
					Page:    strPtr(originsIndex),
					Headers: map[string]string{"content-type": "application/json", "x-api-key": "v1"}, Body: []byte(`{}`)})
				if err != nil {
					t.Fatal(err)
				}
			}
			byMethod := map[string]map[int32]bool{}
			for _, r := range seen() {
				method, _, _ := strings.Cut(r.key, " ")
				if byMethod[method] == nil {
					byMethod[method] = map[int32]bool{}
				}
				byMethod[method][r.conn] = true
			}
			if len(byMethod["OPTIONS"]) != 1 || len(byMethod["POST"]) != 1 {
				t.Fatalf("connections by method: %v", byMethod)
			}
			for conn := range byMethod["OPTIONS"] {
				if byMethod["POST"][conn] {
					t.Errorf("the preflights and the credentialed requests shared connection %d", conn)
				}
			}
		})
	}
}

// What makes a Firefox connection experienced: a request handed to it after
// it came up. A connection opened ahead of any request (Preconnect) is that
// with its first; one opened for a request, with its second. HTTP/1.1
// connections are never shared between the kinds.
func TestFirefoxSharesOnlyAnExperiencedConnection(t *testing.T) {
	fetch := func(creds string) *Request {
		return &Request{Method: "GET", URL: originsS + "/x", Mode: ModeFetch, Page: strPtr(originsIndex),
			Credentials: creds}
	}
	t.Run("preconnected", func(t *testing.T) {
		st, caPath, _ := originsStand(t, []string{"h2"})
		s := originsSession(t, "firefox-159-windows", caPath, st, Options{})
		if _, err := s.Preconnect(fetch(CredentialsInclude)); err != nil {
			t.Fatal(err)
		}
		for _, creds := range []string{CredentialsInclude, CredentialsOmit} {
			if _, err := s.Do(fetch(creds)); err != nil {
				t.Fatal(err)
			}
		}
		if got := st.accepted.Load(); got != 1 {
			t.Errorf("%d connections: the one opened ahead takes both kinds after its first request", got)
		}
	})
	t.Run("http/1.1", func(t *testing.T) {
		st, caPath, _ := originsStand(t, []string{"http/1.1"})
		s := originsSession(t, "firefox-159-windows", caPath, st, Options{})
		for _, creds := range []string{CredentialsInclude, CredentialsInclude, CredentialsInclude, CredentialsOmit} {
			if _, err := s.Do(fetch(creds)); err != nil {
				t.Fatal(err)
			}
		}
		if got := st.accepted.Load(); got != 2 {
			t.Errorf("%d connections, want the credentialed one and one without credentials", got)
		}
	})
}
