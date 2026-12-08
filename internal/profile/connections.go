package profile

// ConnPolicy is how a browser family spends connections — something a CDN
// sees before it sees a single header: how many TLS handshakes a page's
// burst of requests costs, which hosts share a connection, which requests a
// browser keeps apart. Every field is measured on the hcapture -subres stand
// (Chrome 153, Firefox 156; docs/STAGE21-RESULTS.md); a family with no
// measurement gets the zero policy, which is the library's behaviour before
// 0.13: a connection per request until one is pooled, nothing shared across
// names, nothing kept apart.
type ConnPolicy struct {
	// Attempts is how many connections a burst of parallel first requests
	// to a host opens at most while the host's protocol is unknown. A
	// browser cannot know whether the server speaks HTTP/2 before the first
	// handshake answers, so it races a few; the first to come up as HTTP/2
	// carries every request, and the rest are closed. Chrome 153 opened
	// min(n, 4) for n parallel fetches (1, 2, 4 and 4 for 1, 2, 4 and 16;
	// 3 or 4 for 8, by timing), Firefox 156 min(n, 6). Zero keeps the old
	// behaviour: one attempt per request.
	Attempts int
	// SpareBeforePreface says how a spare that came up as HTTP/2 is closed:
	// true — right after the TLS handshake, before the HTTP/2 preface
	// (Chrome: the stand read EOF where the preface was due); false — after
	// the preface and SETTINGS, with GOAWAY (Firefox). Either way attempts
	// still in their handshake are abandoned.
	SpareBeforePreface bool
	// IPPooling lets an HTTP/2 connection serve another name that resolves
	// to the same address when the connection's certificate covers that
	// name and was verified, as Chrome does (api.a.localhost rode on the
	// connection www.a.localhost opened, and later on one d.localhost
	// opened). Chrome refuses a wildcard over a registry-controlled name
	// for this: *.localhost did not pool b.localhost. Firefox pooled nothing
	// on the stand, but the stand's certificate is trusted there through an
	// override, which switches Firefox's coalescing off; its rule is not
	// measured and is left off.
	IPPooling bool
	// SplitCredentials keeps requests made without credentials — a fetch
	// with credentials "omit", a cross-origin one without "include", a CORS
	// preflight — on connections of their own, with TLS sessions of their
	// own. Chrome's privacy mode: an <img crossorigin> to another site and a
	// plain <img> to the same host went on two connections, as did fetch
	// with credentials "omit" and "include". Firefox keys its connections by
	// the same bit (the anonymous flag of nsHttpConnectionInfo) and lets
	// ShareExperienced bridge the two.
	SplitCredentials bool
	// ShareExperienced lets a request with no connection of its own kind
	// ride an HTTP/2 connection of the other kind, once that connection has
	// been handed a request after it came up — Firefox's
	// nsHttpConnectionMgr::GetOrCreateConnectionEntry ("coalescing h2/3
	// an/onymous connections", for a connection that IsExperienced()). A
	// connection opened for a request is handed it before its handshake and
	// becomes experienced with its second; one that was up first, with its
	// first. Seen in Firefox 161.0.1's own log against a real host
	// (2026-12-08): after one credentialed fetch a fetch without credentials
	// opened a connection of its own, after two it rode the first one. On
	// the stand, where a connection to localhost is up before the request
	// reaches it, one request was enough — which is how 0.13 came to read
	// Firefox as keeping both kinds on one connection.
	ShareExperienced bool
	// PartitionBySite keys connections by the top-level site a request is
	// made under — the address bar's, for a top-level navigation the
	// destination's own. Chrome's NetworkAnonymizationKey and Firefox's
	// partition key both do: b under a, b at the top level and b under c
	// went on three connections in both (cmd/hcapture -chips).
	PartitionBySite bool
	// FramePartition adds whether the request comes from — or, for a
	// frame's document, is — a frame cross-site to the top level (the
	// NetworkAnonymizationKey's bit): Chrome put a's image of b on one
	// connection, the frame of b under a and its fetch on another. Firefox
	// put all three on one.
	FramePartition bool
	// RetryForgetsTickets drops the server's TLS session tickets before a
	// request is sent again after the connection it went out on died, so
	// the retry's handshake is a full one. Firefox's
	// nsHttpTransaction::Restart evicts every token of the connection's peer
	// (SSLTokensCache::RemoveAll, "a poisoned token loops") — seen in its
	// own log on hcapture -close (Firefox 161.0.1, 2026-12-08): each
	// RemoveSSLToken, then a connection with no token to offer. Every retry
	// on the stand and the one in the field report's run (issues-6) was a
	// full handshake. Chromium's rule is not measured.
	RetryForgetsTickets bool
}

// ConnPolicyFor returns the family's connection policy.
func ConnPolicyFor(family string) ConnPolicy {
	if Chromium(family) {
		return ConnPolicy{Attempts: 4, SpareBeforePreface: true, IPPooling: true,
			SplitCredentials: true, PartitionBySite: true, FramePartition: true}
	}
	switch family {
	case "firefox", "tor":
		// Keyed by site since 0.14; 0.13 kept Firefox's pool whole. By
		// credentials, with experienced connections shared, since 0.41.
		return ConnPolicy{Attempts: 6, PartitionBySite: true, SplitCredentials: true, ShareExperienced: true,
			RetryForgetsTickets: true}
	}
	return ConnPolicy{}
}

// Chromium reports a family built on Chromium's network stack, whose
// behaviour below the page -- connections, HTTP/2 priorities, proxy tunnels --
// is Chrome's whatever the brand.
func Chromium(family string) bool {
	switch family {
	case "chrome", "chromium", "edge", "yandex", "opera", "brave", "samsung":
		return true
	}
	return false
}
