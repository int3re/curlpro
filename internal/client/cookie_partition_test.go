package client

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestCompleteCookiePartitionKeys(t *testing.T) {
	s := auditSessionProfile(t, "chrome-154-windows", Options{Cookies: true})
	u, _ := url.Parse("https://a.test/x")
	keys := []*CookiePartitionKey{
		{TopLevelSite: "https://a.test"},
		{TopLevelSite: "https://a.test", HasCrossSiteAncestor: true},
		{OpaqueID: "context-one", HasCrossSiteAncestor: true},
		{OpaqueID: "context-two", HasCrossSiteAncestor: true},
		{OpaqueID: "context-one"},
	}
	for i, k := range keys {
		if err := s.SetCookies([]Cookie{{Name: "same", Value: string(rune('a' + i)), Domain: "a.test", Path: "/", Secure: true, SameSite: "none", PartitionKey: k}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		for i, k := range keys {
			r := &Request{Method: "GET", URL: u.String(), Mode: ModeFetch, Page: strPtr(u.String()), CookiePartition: k}
			if got := s.cookieHeader(r, u); got != "same="+string(rune('a'+i)) {
				t.Fatalf("partition %d: %s", i, got)
			}
		}
		if got := s.cookieHeader(&Request{URL: u.String(), Mode: ModeNavigate}, u); got != "same=a" {
			t.Fatalf("navigation leaked partitions: %s", got)
		}
		if got := s.cookieHeader(&Request{URL: u.String(), Mode: ModeFetch, Page: strPtr("https://b.test"), TopLevel: strPtr("https://a.test"), Credentials: CredentialsInclude}, u); got != "same=b" {
			t.Fatalf("ancestor not inferred: %s", got)
		}
	}
	check()
	saved, _ := json.Marshal(s.Cookies())
	var restored []Cookie
	if err := json.Unmarshal(saved, &restored); err != nil {
		t.Fatal(err)
	}
	s.ClearCookies()
	if err := s.SetCookies(restored); err != nil {
		t.Fatal(err)
	}
	check()
	// Public snapshots must not allow mutation of keys held by the jar.
	snapshot := s.Cookies()
	snapshot[0].PartitionKey.OpaqueID = "changed"
	check()
	for _, k := range keys {
		r := &Request{URL: u.String(), Mode: ModeFetch, Page: strPtr(u.String()), CookiePartition: k, cookieLog: &cookieLog{}}
		s.storeCookies(r, u, parseSetCookies([]string{"same=replaced; Path=/; Secure; SameSite=None; Partitioned", "new=1; Path=/; Secure; SameSite=None; Partitioned"}))
		changes, _ := json.Marshal(r.cookieLog.changes())
		var undo []CookieChange
		json.Unmarshal(changes, &undo)
		if err := s.UndoCookies(undo); err != nil {
			t.Fatal(err)
		}
		check()
	}
}

func TestCookiePartitionValidation(t *testing.T) {
	for _, key := range []*CookiePartitionKey{
		{HasCrossSiteAncestor: true},
		{TopLevelSite: "not a site"},
		{TopLevelSite: "https://a.test", OpaqueID: "ambiguous"},
		{OpaqueID: "a\x00b"},
		{OpaqueID: strings.Repeat("x", 257)},
	} {
		if _, err := key.normalized(); err == nil {
			t.Fatalf("accepted invalid key: %+v", key)
		}
		if err := (&Request{URL: "https://a.test", CookiePartition: key}).validate(true); err == nil {
			t.Fatal("request ignored bad key")
		}
	}
	if _, err := cookiePartition("https://a.test", &CookiePartitionKey{TopLevelSite: "https://b.test"}); err == nil {
		t.Fatal("conflicting legacy/new keys accepted")
	}
}

func TestExplicitCookieContextsIsolateOtherState(t *testing.T) {
	s := auditSessionProfile(t, "chrome-154-windows", Options{Cookies: true})
	u, _ := url.Parse("https://a.test/x")
	caches, pools := map[string]bool{}, map[string]bool{}
	for _, k := range []*CookiePartitionKey{{TopLevelSite: "https://a.test"}, {TopLevelSite: "https://a.test", HasCrossSiteAncestor: true}, {OpaqueID: "one"}, {OpaqueID: "two"}} {
		r := &Request{URL: u.String(), Mode: ModeFetch, CookiePartition: k, cookieLog: &cookieLog{}}
		cache, pool := s.cacheKey(r, u), s.partition(dialSpec{}, r, u).site
		if caches[cache] || pools[pool] {
			t.Fatal("explicit contexts share cache or connections")
		}
		caches[cache], pools[pool] = true, true
		s.storeCookies(r, u, parseSetCookies([]string{"same=1; Path=/; Secure; SameSite=None; Partitioned"}))
		changes := r.cookieLog.changes()
		changes[0].PartitionKey.OpaqueID = "mutated"
		if got := s.cookieHeader(r, u); got != "same=1" {
			t.Fatal("caller mutated live cookie key", got)
		}
		if r.cookieLog.changes()[0].PartitionKey.OpaqueID == "mutated" {
			t.Fatal("caller mutated rollback key")
		}
	}
}
