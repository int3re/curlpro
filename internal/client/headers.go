package client

import (
	"net/textproto"
	"net/url"
	"sort"
	"strings"

	http "github.com/curlpro/curlpro/third_party/fhttp"
)

// cookieHeader builds the cookie header value from the session jar, after
// the browser's rules for the request (cookiesFor).
func (s *Session) cookieHeader(r *Request, u *url.URL) string {
	if s.cookieJar() == nil {
		return ""
	}
	cookies := s.cookiesFor(r, u)
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// http1Order returns the header order for HTTP/1.1.
//
// In HTTP/2 names must be lowercase, in HTTP/1.1 the case is free — and
// browsers use it. Hence a separate order: it carries the case as well.
//
// The flag comes from the connection's protocol rather than from the ForceHTTP1
// option: a server without h2 negotiates http/1.1 without being forced. The
// order used to depend on the option, and such a request went out with
// lowercase names, without Connection and with Host at the very end — fhttp
// added it itself, and the sorter put an unknown name last.
func (s *Session) http1Order(h1 bool, tpl headerTemplate) []string {
	if !h1 {
		return nil
	}
	if tpl.h1 != nil {
		return tpl.h1
	}
	return s.http1Fallback(tpl.names())
}

// http1Fallback builds the HTTP/1.1 order for a set without an http1 order of
// its own: Host first, as RFC 7230 requires, the rest in canonical case.
//
// This is an approximation, not a fingerprint: Chrome keeps sec-ch-* and
// priority lowercase, Firefox writes Priority and TE, and without a measurement
// there is no guessing. Still better than the old behaviour with Host at the tail.
func (s *Session) http1Fallback(names []string) []string {
	order := make([]string, 0, len(names)+2)
	order = append(order, "Host")
	if s.profile.HTTP1.Connection != "" {
		order = append(order, "Connection")
	}
	for _, n := range names {
		order = append(order, textproto.CanonicalMIMEHeaderKey(n))
	}
	return order
}

// headerKV is a header with the case of its name preserved.
type headerKV struct{ Key, Value string }

// buildHeaders assembles the request headers in send order.
//
// Order and case are part of the fingerprint just as much as the set, so they
// are stated explicitly rather than left to a map. Sources, lowest priority
// first: profile headers -> session headers -> request headers.
//
// Shared by HTTP/1.1, HTTP/2 and HTTP/3: the paths differ only in the Header
// type (fhttp versus net/http) and in service keys, while the assembly rules
// are one. While there were two copies, HTTP/3 quietly lost SuppressHeaders and the cookie slot.
//
// h1Order is non-empty only for HTTP/1.1: there Host and Connection are added,
// which HTTP/2 never has, and the case the profile sets is used.
func (s *Session) buildHeaders(r *Request, u *url.URL, host string, h1Order []string) []headerKV {
	return s.buildHeadersWith(r, u, host, h1Order, s.templateAt(r, u))
}

// buildHeadersWith is buildHeaders over a template the caller already chose.
func (s *Session) buildHeadersWith(r *Request, u *url.URL, host string, h1Order []string, tpl headerTemplate) []headerKV {
	useDefaults := s.useDefaultHeaders(r)
	// The initiator, when the caller named one: Referer, Origin and
	// sec-fetch-site are derived from it below, the way a browser derives them.
	var page *url.URL
	if p := s.pageFor(r); p != "" {
		if parsed, err := url.Parse(p); err == nil {
			page = parsed
		}
	}

	out := make([]headerKV, 0, len(tpl.pairs)+len(r.Headers)+2)
	// A name already present is found case-insensitively and its value
	// rewritten in place.
	//
	// Without that the profile put user-agent, the user passed User-Agent — and
	// the map ended up with two keys for one name in the order. HTTP/1.1 emitted
	// two lines, and HTTP/2 an unpredictable order, because the sorter treats
	// such keys as equal. It reproduced without a user too: the profile puts
	// Sec-Fetch-Site, a redirect puts sec-fetch-site. A scan over a set this
	// small costs less than the map it replaced.
	add := func(key, value string) {
		for i := range out {
			if sameName(out[i].Key, key) {
				// The value is rewritten in place: overriding a profile header that
				// way keeps its position in the fingerprint.
				out[i].Value = value
				return
			}
		}
		out = append(out, headerKV{Key: key, Value: value})
	}

	if useDefaults {
		// For HTTP/1.1 the profile sets its own case and adds Connection, which
		// HTTP/2 never has.
		if len(h1Order) > 0 {
			s.addHTTP1Headers(add, host, h1Order)
		}
		cookie := ""
		if s.useCookies(r) {
			cookie = s.cookieHeader(r, u)
		}
		placedETag, placedLM := false, false
		// On HTTP/1.1 the profile's http1.order defines not only the order but the
		// set as well: Chrome does not send priority over HTTP/1.1, Firefox does
		// not send TE (measured on Chrome 152 and Firefox 154), though HTTP/2 has both.
		h1Set := len(h1Order) > 0 && tpl.h1 != nil
		for _, h := range tpl.pairs {
			if h1Set && !nameIn(h.Key, h1Order) {
				continue
			}
			if v := h.For(r.Method); v != "" {
				// With an initiator the relation is computed rather than taken
				// from the profile, whose value describes a request with none:
				// a typed navigation (none) or a fetch to the page's own origin.
				if page != nil && sameName(h.Key, "sec-fetch-site") {
					v = siteRelationURL(page, u)
				}
				if tpl.revalidatePriority != "" && (r.condETag != "" || r.condLastModified != "") &&
					sameName(h.Key, "priority") {
					v = tpl.revalidatePriority
				}
				add(caseFor(h.Key, h1Order), v)
				continue
			}
			// An empty value is a slot: a position without a value. What goes into
			// it depends on the name; an empty slot drops out, while a position for
			// a header coming from the session, the request or the transport itself
			// (content-length) is preserved by reorder following the profile order.
			switch strings.ToLower(h.Key) {
			case "cookie":
				// cookie takes its own position (in Chrome, between accept-language
				// and priority) instead of being appended, which would skew the
				// fingerprint even without a single user header.
				if cookie != "" {
					add(caseFor(h.Key, h1Order), cookie)
					cookie = ""
				}
			case "origin":
				// A browser sends Origin on any request with a body, including a
				// navigational form POST (measured on Chromium 148), and on every
				// cross-origin fetch, with or without a body (Chrome 153 and
				// Firefox 156). The value is the initiator's origin; without one
				// the request's own origin stands in — the same-origin case.
				//
				// Along a redirect chain the value is the origin the chain
				// started from — a hop to another host does not make the
				// request that host's own — and "null" once a hop has made
				// the origin opaque (nextRequest decides that).
				//
				// A CORS resource — a font, a module script, an element made
				// crossorigin — carries it like a cross-origin fetch, and in
				// Chrome to its own origin as well (profile cors_origin).
				var origin string
				corsOrigin := tpl.cors && (tpl.corsAlways || page == nil || !sameOriginURL(page, u))
				switch {
				case page != nil && (sendsOrigin(r.Method) || (tpl.fetch && !sameOriginURL(page, u)) || corsOrigin):
					origin = originOf(page)
				case page == nil && (sendsOrigin(r.Method) || (tpl.cors && tpl.corsAlways)):
					origin = originOf(u)
					if r.chainOrigin != "" {
						origin = r.chainOrigin
					}
				}
				if origin != "" {
					if r.originTainted {
						origin = "null"
					}
					add(caseFor(h.Key, h1Order), origin)
				}
			case "if-none-match":
				// The cache's validators and a reload's cache-control, where
				// the browser puts them (the -cache stand: after accept on a
				// subresource and after cookie on a document in Chrome, after
				// sec-fetch-site in Firefox, and the pair in either order).
				if r.condETag != "" {
					add(caseFor(h.Key, h1Order), r.condETag)
					placedETag = true
				}
			case "if-modified-since":
				if r.condLastModified != "" {
					add(caseFor(h.Key, h1Order), r.condLastModified)
					placedLM = true
				}
			case "cache-control":
				if r.reloadCacheControl != "" {
					add(caseFor(h.Key, h1Order), r.reloadCacheControl)
				}
			case "sec-fetch-storage-access":
				// Both browsers send it on a cross-site request that carries
				// credentials, and never on a top-level navigation: a no-cors
				// resource, a credentialed fetch or CORS resource, a frame
				// (Chrome 153 "active", Firefox 156 "none"). The navigation set
				// has no such slot, so only fetch and resource sets get here.
				if v := s.profile.Resources.StorageAccess; v != "" && page != nil &&
					(tpl.fetch || tpl.resource) && siteRelationURL(page, u) == "cross-site" &&
					s.includesCredentials(r, u) {
					add(caseFor(h.Key, h1Order), v)
				}
			case "referer":
				// strict-origin-when-cross-origin, the default policy of both
				// browsers: the page's URL to its own origin, the page's origin
				// elsewhere, nothing from https to http.
				if page != nil {
					if v := refererFor(page, u); v != "" {
						add(caseFor(h.Key, h1Order), v)
					}
				}
			}
		}
		// The profile declared no slot — add it as before, ahead of the user's.
		if cookie != "" {
			add(caseFor("cookie", h1Order), cookie)
		}
		// A profile measured before the cache has no slots for its validators:
		// they still go out, with the custom headers. A reload's cache-control
		// goes only where the profile says the browser sends one.
		if r.condETag != "" && !placedETag {
			add(caseFor("If-None-Match", h1Order), r.condETag)
		}
		if r.condLastModified != "" && !placedLM {
			add(caseFor("If-Modified-Since", h1Order), r.condLastModified)
		}
	}

	// Session headers, then request headers. Overriding a profile header changes
	// only the value: add() does not move a name that is already there, and the
	// position in the fingerprint is kept. A new name goes to the end — the same
	// thing a browser does when fetch() adds a header.
	if s.useSessionHeaders(r) {
		for _, h := range s.headers.All() {
			add(h.Key, h.Value)
		}
	}
	// Map key order is non-deterministic while header order is observable, so
	// the request names are sorted.
	extra := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		extra = append(extra, k)
	}
	sort.Strings(extra)
	for _, k := range extra {
		add(caseFor(k, h1Order), r.Headers[k])
	}

	// An explicit order from the request beats the session's, which beats the
	// profile's. Custom names are inserted before the profile's anchor rather
	// than at the end: the browser appends its service tail last, and a header
	// after it is a visible anomaly.
	//
	// The profile order must take part in this chain even though the headers are
	// already added in the right sequence: without it reorder would never run for
	// HTTP/2 and HTTP/3 (their order comes from the assembly, not from h1Order) —
	// and the anchor would only work on HTTP/1.1.
	if want := s.wantOrder(r, h1Order, tpl); len(want) > 0 {
		out = reorder(out, want, tpl.anchor)
	}

	// Headers suppressed explicitly — by the request, or by the session for
	// every request. They come from the profile, so they are removed here
	// rather than from r.Headers. A name the request sets itself is left
	// alone by the session's suppression: the request is the more specific
	// statement of the two.
	for _, name := range r.SuppressHeaders {
		out = withoutHeader(out, name)
	}
	if s.useSessionHeaders(r) {
		for _, name := range s.headers.Suppressed() {
			if requestSets(r, name) {
				continue
			}
			out = withoutHeader(out, name)
		}
	}
	return out
}

// withoutHeader removes a header by name, case-insensitively.
func withoutHeader(have []headerKV, name string) []headerKV {
	for i, h := range have {
		if sameName(h.Key, name) {
			return append(have[:i], have[i+1:]...)
		}
	}
	return have
}

// requestSets reports whether the request itself carries the header.
func requestSets(r *Request, name string) bool {
	for k := range r.Headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// sessionSets reports whether the session's own headers, which this request
// carries, set the name.
func (s *Session) sessionSets(r *Request, name string) bool {
	if !s.useSessionHeaders(r) {
		return false
	}
	for _, h := range s.headers.All() {
		if strings.EqualFold(h.Key, name) {
			return true
		}
	}
	return false
}

// renderer says a page makes the request rather than the browser process: a
// fetch or a subresource, not a navigation or a frame.
func (t headerTemplate) renderer() bool {
	return t.fetch || (t.resource && !t.frame)
}

// laysOutPage says the request's cluster is Blink's header map: a request a
// page makes (fetch, XHR, a subresource; not a frame, which the browser
// process navigates) on a Chromium of 129 or later, with no order of the
// caller's own.
func (s *Session) laysOutPage(r *Request, tpl headerTemplate) bool {
	if !s.blinkMap || r == nil || r.preflight || !tpl.renderer() {
		return false
	}
	return len(r.HeaderOrder) == 0 && len(s.opts.HeaderOrder) == 0
}

// wantOrder returns the desired order for a request: the request's explicit
// order, the session's, the profile's HTTP/1.1 order or the profile's general one.
//
// On a redirect hop Chromium moves the client hints around: sec-ch-ua,
// sec-ch-ua-mobile and sec-ch-ua-platform go after Sec-Fetch-Dest, and Referer
// follows them (measured on Chrome 152, both hops — browser-initiated and via a
// link). Profiles without sec-ch-* (Firefox, Safari) are unaffected.
func (s *Session) wantOrder(r *Request, h1Order []string, tpl headerTemplate) []string {
	base := firstNonEmpty(h1Order, tpl.names())
	want := base
	if explicit := firstNonEmpty(r.HeaderOrder, s.opts.HeaderOrder); len(explicit) > 0 {
		want = expandOrder(explicit, base)
	}
	if r.RedirectHop {
		want = redirectHopOrder(want)
	}
	return want
}

// OrderEllipsis is the placeholder in a caller's header order that stands for
// the profile's own headers — "the browser's order goes here".
const OrderEllipsis = "..."

// expandOrder turns a caller's order pattern into a full order over base, the
// profile's order for the transport.
//
// A pattern names the headers whose places the caller sets and marks with
// "..." where the profile's headers go. So [... accept x-api-key ...] puts a
// custom header right after Accept and leaves everything else as the browser
// sends it, [x-api-key ...] puts it first, and [... x-api-key] last. With
// several "..." an unnamed profile header stays beside the named profile
// neighbour it follows in base: it goes into the first "..." after that
// neighbour, or into the first slot when nothing named precedes it. A pattern
// without "..." is the pattern followed by "...": the names in that order, the
// rest of the profile after them.
//
// Names in the pattern that the request does not carry are harmless — reorder
// skips them — so one pattern serves every request of a session. Names
// missing from both the pattern and base are custom headers, and those still
// go before the profile's anchor, where a browser would put them.
func expandOrder(pattern, base []string) []string {
	slots := make([]int, 0, 2) // pattern positions of "..."
	posOf := make(map[string]int, len(pattern))
	for i, p := range pattern {
		if p == OrderEllipsis {
			slots = append(slots, i)
			continue
		}
		posOf[strings.ToLower(p)] = i
	}
	if len(slots) == 0 {
		pattern = append(append(make([]string, 0, len(pattern)+1), pattern...), OrderEllipsis)
		slots = append(slots, len(pattern)-1)
	}
	// slotAfter is the slot an unnamed header falls into once the named
	// header at pattern position pos has been passed in base.
	slotAfter := func(pos int) int {
		for k, at := range slots {
			if at > pos {
				return k
			}
		}
		return len(slots) - 1
	}
	fill := make([][]string, len(slots))
	cur := 0
	for _, b := range base {
		if pos, named := posOf[strings.ToLower(b)]; named {
			cur = slotAfter(pos)
			continue
		}
		fill[cur] = append(fill[cur], b)
	}
	out := make([]string, 0, len(pattern)+len(base))
	k := 0
	for _, p := range pattern {
		if p == OrderEllipsis {
			out = append(out, fill[k]...)
			k++
			continue
		}
		out = append(out, p)
	}
	return out
}

// validateOrder refuses an order pattern that cannot mean one thing: a name
// listed twice, or an empty name.
func validateOrder(order []string) error {
	seen := make(map[string]bool, len(order))
	for _, name := range order {
		if name == OrderEllipsis {
			continue
		}
		if strings.TrimSpace(name) == "" {
			return configErr("header_order: an empty name")
		}
		key := strings.ToLower(name)
		if seen[key] {
			return configErr("header_order: %q is listed twice", name)
		}
		seen[key] = true
	}
	return nil
}

func redirectHopOrder(want []string) []string {
	var hints, rest []string
	for _, name := range want {
		switch ln := strings.ToLower(name); {
		case strings.HasPrefix(ln, "sec-ch-"):
			hints = append(hints, name)
		case ln == "referer":
			// Will be moved along with the client hints.
		default:
			rest = append(rest, name)
		}
	}
	if len(hints) == 0 {
		return want
	}
	block := append(hints, "referer")
	at := len(rest)
	for i, name := range rest {
		if strings.EqualFold(name, "sec-fetch-dest") {
			at = i + 1
			break
		}
	}
	if at == len(rest) {
		for i, name := range rest {
			if strings.EqualFold(name, "accept-encoding") {
				at = i
				break
			}
		}
	}
	out := make([]string, 0, len(want)+1)
	out = append(out, rest[:at]...)
	out = append(out, block...)
	return append(out, rest[at:]...)
}

func nameIn(name string, list []string) bool {
	for _, n := range list {
		if sameName(n, name) {
			return true
		}
	}
	return false
}

// sameName compares two header names case-insensitively. A header name is
// ASCII (RFC 9110 5.1), so names of different lengths differ, and most
// comparisons of a header set end on the length.
func sameName(a, b string) bool {
	return len(a) == len(b) && strings.EqualFold(a, b)
}

// pickAnchor picks the first anchor from the list that is present among the names.
//
// A list is needed because for one browser the anchor depends on the transport:
// in Firefox custom headers go before Connection, which HTTP/2 does not have —
// there they stand before Upgrade-Insecure-Requests.
func pickAnchor(anchors string, names []string) string {
	for rest := anchors; rest != ""; {
		var a string
		a, rest, _ = strings.Cut(rest, ",")
		if a = strings.TrimSpace(a); a != "" && nameIn(a, names) {
			return a
		}
	}
	return ""
}

// sendsOrigin reports whether a browser adds Origin to a request with this method.
// Fetch: Origin is set on everything except GET and HEAD.
func sendsOrigin(method string) bool {
	switch strings.ToUpper(method) {
	case "", http.MethodGet, http.MethodHead:
		return false
	}
	return true
}

func originOf(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// refererFor is the Referer a page sends to a URL under
// strict-origin-when-cross-origin (measured on Chrome 153 and Firefox 156):
// the page's URL, fragment and credentials stripped, to its own origin; the
// page's origin with a trailing slash to any other; nothing at all when a
// secure page reaches for a cleartext URL.
func refererFor(page, u *url.URL) string {
	if page.Scheme == "https" && u.Scheme != "https" {
		return ""
	}
	if sameOriginURL(page, u) {
		full := *page
		full.Fragment, full.RawFragment, full.User = "", "", nil
		return full.String()
	}
	return originOf(page) + "/"
}

// wireOrder returns the names for the service order key, in lowercase.
//
// The list includes profile names the request does not have yet: Content-Length
// is added by the transport after the headers are assembled, and without a
// reserved place it ends up at the very tail — whereas a browser sends it right
// after Connection. A name with no header behind it is simply never met by the
// sorter, so spare places do no harm.
//
// Custom names (those the profile does not list) are inserted before the anchor,
// exactly where reorder placed them.
func wireOrder(built []headerKV, want, wantLower []string, anchor string) []string {
	out := make([]string, 0, len(built)+len(want))
	if len(want) == 0 {
		for _, h := range built {
			out = append(out, strings.ToLower(h.Key))
		}
		return out
	}

	// built follows want for every name want knows — reorder put it so, and
	// suppression only takes names out — so one forward pass tells the known
	// names from the custom ones reorder placed before the anchor.
	var custom []string
	j := 0
	for _, h := range built {
		k := j
		for k < len(want) && !sameName(want[k], h.Key) {
			k++
		}
		if k == len(want) {
			custom = append(custom, strings.ToLower(h.Key))
			continue
		}
		j = k + 1
	}

	anchored := pickAnchor(anchor, want)
	for i, w := range want {
		if custom != nil && anchored != "" && sameName(w, anchored) {
			out = append(out, custom...)
			custom = nil
		}
		if wantLower != nil {
			out = append(out, wantLower[i])
		} else {
			out = append(out, strings.ToLower(w))
		}
	}
	// The anchor was not in the order — the rest goes to the end.
	return append(out, custom...)
}

// applyHeaders writes the headers into an fhttp request (HTTP/1.1 and HTTP/2).
// h1 says the connection negotiated http/1.1.
func (s *Session) applyHeaders(req *http.Request, r *Request, u *url.URL, h1 bool) {
	host := u.Host
	if req.Host != "" {
		host = req.Host
	}
	if len(r.HeadersRaw) > 0 {
		order := rawHeaderSet(req.Header, r.HeadersRaw, host, h1)
		req.Header[http.HeaderOrderKey] = order
		if len(s.profile.HTTP2.PseudoOrder) > 0 {
			req.Header[http.PHeaderOrderKey] = s.profile.HTTP2.PseudoOrder
		}
		return
	}
	tpl := s.templateAt(r, u)
	h1Order := s.http1Order(h1, tpl)
	built := s.buildHeadersWith(r, u, host, h1Order, tpl)
	page := s.laysOutPage(r, tpl)
	s.noiseNetworkHints(built, u, tpl.renderer())
	s.farbleAcceptLanguage(built, r, u)

	// The map is made at its final size, and every value slice is cut from one
	// backing array: filling an empty map one header at a time grew it three
	// times and allocated a slice per header.
	if len(req.Header) == 0 {
		req.Header = make(http.Header, len(built)+3)
	}
	vals := make([]string, len(built))
	for i, h := range built {
		// A direct map write instead of Set: that one canonicalises the name and
		// would erase the case the profile set.
		vals[i] = h.Value
		req.Header[h.Key] = vals[i : i+1 : i+1]
	}
	suppressDefaultUA(req.Header, built, h1)
	// fhttp looks the position up by the lowercase name (headerSorter.Less), so
	// the order is passed lowercase. The case that reaches the wire comes from the
	// map keys themselves and plays no part here.
	want := s.wantOrder(r, h1Order, tpl)
	if page {
		// wireOrder reads built in want's order: the cluster moved, so built
		// follows it.
		want = s.pageOrder(r, built, want)
		built = reorder(built, want, tpl.anchor)
	}
	req.Header[http.HeaderOrderKey] = wireOrder(built, want, tpl.lowerOf(want), tpl.anchor)
	if len(s.profile.HTTP2.PseudoOrder) > 0 {
		req.Header[http.PHeaderOrderKey] = s.profile.HTTP2.PseudoOrder
	}
}

// rawHeaderSet fills h with a request's HeadersRaw as given and returns the
// send order: lowercase names, each once, where it first appears (repeats
// of a name are written together there). HTTP/1.1 keeps the case and gets
// Host first when the list has none; HTTP/2 and HTTP/3 write lowercase.
// Pseudo-headers in the list are skipped: the request's own go out.
func rawHeaderSet(h map[string][]string, raw [][2]string, host string, h1 bool) []string {
	for k := range h {
		delete(h, k)
	}
	built := make([]headerKV, 0, len(raw)+1)
	if h1 {
		hasHost := false
		for _, kv := range raw {
			if sameName(kv[0], "host") {
				hasHost = true
				break
			}
		}
		if !hasHost {
			built = append(built, headerKV{Key: "Host", Value: host})
		}
	}
	for _, kv := range raw {
		name := kv[0]
		if strings.HasPrefix(name, ":") {
			continue // the request's own pseudo-headers stand
		}
		if !h1 {
			name = strings.ToLower(name)
		}
		built = append(built, headerKV{Key: name, Value: kv[1]})
	}
	order := make([]string, 0, len(built))
	seen := make(map[string]bool, len(built))
	for _, kv := range built {
		// On HTTP/1.1 the transport writes Content-Length and
		// Transfer-Encoding from the body itself, where the order puts them:
		// the caller's copy went out beside its own, twice.
		if h1 && (sameName(kv.Key, "content-length") || sameName(kv.Key, "transfer-encoding")) {
			if lk := strings.ToLower(kv.Key); !seen[lk] {
				seen[lk] = true
				order = append(order, lk)
			}
			continue
		}
		h[kv.Key] = append(h[kv.Key], kv.Value)
		if lk := strings.ToLower(kv.Key); !seen[lk] {
			seen[lk] = true
			order = append(order, lk)
		}
	}
	suppressDefaultUA(h, built, h1)
	return order
}

// suppressDefaultUA stops the transport from substituting its own User-Agent.
//
// Without a user-agent in the map fhttp writes Go-http-client/1.1 or /2.0, and
// h3 writes quic-go HTTP/3: the "full control over the set" mode silently got
// the loudest non-browser marker there is.
//
// The form of the suppression depends on the transport. HTTP/1.1 writes every
// value as a line, and an empty string would reach the wire as "user-agent: " —
// there an empty slice is needed, which writeSubset skips. HTTP/2 and HTTP/3, on
// the contrary, skip an empty slice before the didUA check and substitute the
// default anyway — there an empty string is needed, which they read as "do not send".
func suppressDefaultUA(h map[string][]string, built []headerKV, h1 bool) {
	for _, kv := range built {
		if sameName(kv.Key, "user-agent") {
			return
		}
	}
	if h1 {
		h["user-agent"] = []string{}
	} else {
		h["user-agent"] = []string{""}
	}
}

// addHTTP1Headers adds what HTTP/2 never has.
//
// Host is required by RFC 7230 and comes first in Chrome; Connection is sent
// explicitly by the browser even though keep-alive is implied in HTTP/1.1.
func (s *Session) addHTTP1Headers(add func(k, v string), host string, order []string) {
	for _, name := range order {
		switch {
		case sameName(name, "host"):
			add(name, host)
		case sameName(name, "connection"):
			if v := s.profile.HTTP1.Connection; v != "" {
				add(name, v)
			}
		}
	}
}

// caseFor returns a header name in the case the profile sets.
// When the profile does not know it, the original case is kept.
func caseFor(key string, order []string) string {
	for _, name := range order {
		if sameName(name, key) {
			return name
		}
	}
	return key
}

// reorder arranges the headers according to want.
//
// Names missing from want are inserted before anchor, keeping their original
// relative order. An empty anchor means "at the end" — the old behaviour and the
// fallback for profiles that set no anchor.
//
// The anchor is needed because the browser appends its service tail
// (accept-encoding, cookie, priority) last: a custom header after it stands out.
func reorder(have []headerKV, want []string, anchor string) []headerKV {
	// The usual case costs one pass: the set was assembled in the order it is
	// wanted in, and nothing outside that order was added.
	if inOrder(have, want) {
		return have
	}
	// have holds each name once (buildHeaders merges case variants), so a
	// name in want matches at most one entry.
	used := make([]bool, len(have))
	ordered := make([]headerKV, 0, len(have))
	for _, w := range want {
		for i, h := range have {
			if !used[i] && sameName(h.Key, w) {
				ordered = append(ordered, h)
				used[i] = true
				break
			}
		}
	}

	var rest []headerKV
	for i, h := range have {
		if !used[i] {
			rest = append(rest, h)
		}
	}
	if len(rest) == 0 {
		return ordered
	}

	at := len(ordered)
	if anchor != "" {
		for _, a := range strings.Split(anchor, ",") {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			found := -1
			for i, h := range ordered {
				if strings.EqualFold(h.Key, a) {
					found = i
					break
				}
			}
			if found >= 0 {
				at = found
				break
			}
		}
	}
	out := make([]headerKV, 0, len(have))
	out = append(out, ordered[:at]...)
	out = append(out, rest...)
	return append(out, ordered[at:]...)
}

// inOrder reports whether every header of have appears in want, in want's
// order: then reorder has nothing to do.
func inOrder(have []headerKV, want []string) bool {
	j := 0
	for _, h := range have {
		for j < len(want) && !sameName(want[j], h.Key) {
			j++
		}
		if j == len(want) {
			return false
		}
		j++
	}
	return true
}

func firstNonEmpty(lists ...[]string) []string {
	for _, l := range lists {
		if len(l) > 0 {
			return l
		}
	}
	return nil
}
