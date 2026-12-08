// Command curlpro is the C-shared library: the entry point for bindings.
//
// The exchange happens through JSON strings passed as char*: slower than
// structs, but it removes the need to keep a C header in sync with every
// binding. The export set is deliberately narrow — widen it when needed.
//
// Memory ownership: every string returned by the library is allocated in C
// and must be released with curlpro_free. The caller has to do it,
// otherwise it leaks.
//
// A panic inside an export is fatal to the process that loaded the library:
// cgo has no handler that would turn it into a Python exception. That is why
// every export catches recover and returns an error envelope.
//
// Build:
//
//	go build -buildmode=c-shared -o dist/curlpro.dll ./lib
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/curlpro/curlpro/internal/client"
	"github.com/curlpro/curlpro/internal/profile"
)

var (
	registry = profile.NewRegistry()

	sessionsMu sync.RWMutex
	sessions   = map[int64]*client.Session{}
	nextID     atomic.Int64
)

// result is the single response envelope. A binding always receives valid
// JSON and reads the failure from the error field, not from a return code.
//
// code is the machine-readable error code (client.ErrorCode) when known: from
// the text alone Python could not tell a server close from a read timeout.
type result struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Code  string `json:"code,omitempty"`
	// Details are the error's machine-readable fields beyond its code — a
	// proxy failure's stage and status — which the Python class carries as
	// attributes. Absent for errors that have none.
	Details map[string]any  `json:"details,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// errorDetails extracts the fields Python attaches to the exception.
func errorDetails(err error) map[string]any {
	var pe *client.ProxyError
	if errors.As(err, &pe) {
		d := map[string]any{"stage": pe.Stage}
		if pe.Status != 0 {
			d["status"] = pe.Status
		}
		// No phase: the stage says it, and bindings take these fields by
		// name (Python's ProxyError would refuse one it does not know).
		return d
	}
	var ce *client.CORSError
	if errors.As(err, &ce) {
		return map[string]any{"method": ce.Method, "url": ce.URL, "reason": ce.Reason,
			"status": ce.Status, "headers": ce.Headers}
	}
	// tls_alert, goaway, reset and h2_protocol name their numbers.
	return withPhase(client.ErrorDetails(err), err)
}

// withPhase adds details.phase — where the request failed (0.33).
func withPhase(d map[string]any, err error) map[string]any {
	if ph := client.ErrorPhase(err); ph != "" {
		if d == nil {
			d = map[string]any{}
		}
		d["phase"] = ph
	}
	return d
}

func respond(data any, err error) *C.char {
	var r result
	if err != nil {
		r.Error = err.Error()
		r.Code = string(client.Code(err))
		r.Details = errorDetails(err)
	} else {
		r.OK = true
		if data != nil {
			enc, mErr := json.Marshal(data)
			if mErr != nil {
				r.OK, r.Error = false, "encoding response: "+mErr.Error()
			} else {
				r.Data = enc
			}
		}
	}
	out, _ := json.Marshal(r)
	return C.CString(string(out))
}

// recoverInto turns a panic inside an export into an error envelope.
func recoverInto(out **C.char) {
	if r := recover(); r != nil {
		*out = respond(nil, fmt.Errorf("internal library error: %v", r))
	}
}

//export curlpro_free
func curlpro_free(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

// Version is the version of the native part.
//
// Major and minor form the ABI: Python requires a minimum (REQUIRED_VERSION
// in _ffi.py) and refuses to work with an older library. The minor is raised
// whenever Python starts depending on a new export or configuration field —
// otherwise an old DLL silently ignores the unknown field and an option like
// follow_redirects=False simply has no effect.
//
// Since 0.34.0 it is the package's version too — the wheel, the header and the
// bindings say the same (scripts/version.py writes and checks them all) — so a
// patch adds nothing to the ABI; new exports and fields wait for a minor.
//
// 0.3.0: the code field in the envelope, max_message_size for WebSocket, and a
// retry object with zero attempts meaning "no retries" rather than "ask the session".
// 0.4.0: mode (navigation or fetch) and keep_alive on the session.
// 0.5.0: device and devices — high-entropy hints driven by Accept-CH.
// 0.6.0: exporting, importing and clearing cookies.
// 0.7.0: asynchronous request start, resolve and ip_version.
// 0.8.0: alt_svc, a custom CA, client certificates, trust_env, a body limit
// and the redirect history in the response.
// 0.9.0: a separate limit on establishing a connection (connect_timeout_ms),
// plus async stream open, chunk read and WebSocket work.
// 0.10.0: per-request protocol (protocol) and per-request profile headers
// (default_headers instead of no_default_headers: they had to be switchable
// on, not only off).
// 0.11.0: per-request switches for the session memory — the cookie jar
// (cookies) and the session headers (session_headers).
// 0.16.0: a limit on waiting for the response headers (response_timeout_ms),
// on the session and per request.
// 0.17.0: dropping a header by name — suppress_headers per request and a
// session-wide suppression export — and the profile's own header values in
// the fingerprint.
// 0.18.0: post_quantum on the session, and the raw ClientHello in the fingerprint.
// 0.19.0: the page a request is made from (page on the session and per
// request, curlpro_session_set_page), and the preview URL in the fingerprint.
// 0.20.0: codes on configuration and capability failures, so a caller can tell
// "never retry" from "retry"; curlpro_profile_capabilities, curlpro_profile_get
// and curlpro_session_preview.
// 0.21.0: credentials, samesite and preflight on the session and per request,
// preflights and history on every response, proxy and CORS error details.
// 0.22.0: the profile-level source block (a profile file carrying it does not
// load into an older library), measured and source in the capabilities and
// the fingerprint, which list_profiles(measured=) reads.
// 0.23.0: device_kind on the profile (a file carrying it does not load into an
// older library), in the capabilities and in the fingerprint; a per-socket
// proxy on WebSocket connect, which the Python side fills from trust_env.
// 0.24.0: resource requests — the profile's resources section (a file
// carrying it does not load into an older library), resource and
// crossorigin per request and in the preview, resources in the capabilities.
// 0.25.0: the HTTP cache (cache on the session, cache_mode per request and
// in the preview, cache on the response, curlpro_session_cache_info and
// curlpro_session_clear_cache), top_level on the session, per request and in
// the preview (curlpro_session_set_top_level), partition on a cookie, and
// partitioning in the capabilities' cookie policy.
// 0.26.0: headers on every redirect hop in history, which Python reads (an
// older library sends none, and r.history[i].headers would be silently
// empty); masque:// proxies, reached over HTTP/3 (an older library refuses the
// scheme); https:// proxies greeted with the profile's ClientHello and
// tunnelled over HTTP/2 when they offer h2.
// 0.27.0: dns on the session (HTTPS records, servers, DNS over HTTPS — an
// older library would ignore it and ask nothing), and the profile-level
// tls.trust_anchors_order (a file carrying it does not load into an older
// library); real ECH from an HTTPS record on Chromium profiles.
// 0.28.0: curlpro_profiles_load_bundle, the signed profile bundle published
// between releases (a binding that calls it needs this library).
// 0.29.0: the machine a device names — device_memory, dpr, viewport,
// color_scheme, reduced_motion, reduced_transparency, rtt, downlink, ect —
// for the client hints a site asks for besides the User-Agent ones (a file
// carrying them does not load into an older library, which decodes
// strictly, so a profile bundle with them asks for this one).
// 0.30.0: hellos in field form a source describes and no browser here sends
// — "always" on padding, an explicit empty ALPS list — and {full_version} in
// a User-Agent template (Yandex on iPhone writes its build); the profiles
// carrying them do not load into an older library.
// 0.31.0: what a transparent proxy needs — timeout_ms 0 is no limit (it was
// 30 s) and idle_timeout_ms cuts a stalled body; trailers in a response and
// curlpro_stream_trailers; a request body written while the request is in
// flight (body_stream, curlpro_request_body_write/_end); the raw connection
// after an upgrade (curlpro_upgrade_open, curlpro_conn_*); the conn_closed
// code.
// 0.32.0: the wire as it is — headers_raw both ways, decompress false,
// interim 1xx, h2_priority per request, conn and timing on every response
// (the JA4 of the hello sent), codes for the transport's failures (dns,
// connect_refused, tls_alert, tls_verify, reset, goaway, h2_protocol,
// eof_before_headers, eof_in_body) with details; ticket_cache shared across
// sessions; a profile given whole to curlpro_session_new and
// curlpro_profile_unregister; quic.raw_client_hello; curlpro_tls_dial.
// 0.33.0: the rest of the proxy's list — a header value that is not UTF-8
// as [name, base64, "base64"] in headers_raw, both ways; Expect:
// 100-continue held for the 100 (expect_continue_ms); details.phase on a
// failure, tls_verify's reason and chain; conn.dns_ms and timing.body_ms;
// a request's own connection ("connection": "new" or an id);
// curlpro_result_event, a handle an event loop waits on; the profile's
// http2.priority_frames, hpack_indexing_policy, disable_cookie_split and
// data_frame_max_size, hpack_name_index, hpack_huffman — the Chromium and
// Gecko families' profiles now encode HPACK as Chrome 156 and Firefox 159
// were measured to; WebSocket over HTTP/2 (connect_protocol on
// curlpro_upgrade_open, RFC 8441); curlpro_decode, the copy of a body relayed
// compressed. The path and query go as Chromium writes them, and a
// Content-Length in headers_raw goes once.
// 0.34.0: the proxy's second list — each 1xx comes to a *_start caller as
// it arrives ("interim_events"), the request-target as given
// ("target_raw"), resolve through a proxy ("resolve_via_proxy",
// conn.resolved_by), and HTTP/3 failures with a phase and the codes of
// TCP's (quic_protocol beside them).
// 0.35.0: the proxy's third list — a plain CONNECT on HTTP/2 through an
// HTTPS proxy from curlpro_upgrade_open ("connect_authority"), as Chrome
// tunnels through googlezip.net; the connection an upgrade came over
// ("info"); the trailers as they came ("trailers_raw", in a response and
// curlpro_stream_trailers).
// 0.36.0: the proxy's fourth list — the server's SETTINGS and connection
// WINDOW_UPDATE in conn and info (peer_settings, peer_window_update), a
// connection opened ahead of its first request (curlpro_preconnect,
// curlpro_preconnect_start), local_address on the session and per request,
// connect_authority through a proxy that speaks HTTP/1.1 or is cleartext,
// and a profile from a client's own bytes (curlpro_profile_from_wire).
// 0.37.0: the proxy's fifth list — alt_svc false is no unasked-for HTTP/3 at
// all (an HTTPS record's alpn=h3 included), HTTP/3's conn as full as TCP's,
// profile_from_wire standing alone (permute_extensions from the hellos),
// connect_unreachable, and the caller's own transport ("dial": "caller",
// curlpro_dial_result).
// 0.38.0: the caller's UDP for QUIC ("udp" asks, a datagram pipe), so
// "dial": "caller" and HTTP/3 go together; local_address in the ask; an
// HTTP/3 conn's local address as routed, not the socket's [::].
// 0.38.1: a patch, nothing new in the ABI — new profiles, and a profile
// without a pool answers only the viewport hints its values carry.
// 0.39.0: a minor for the default alone — chrome-158-windows, the newest
// Chrome captured whole; nothing new in the ABI.
// 0.40.0: the HTTP/2 HEADERS priority per request as Firefox and Chrome set
// it (http2.stream_weights, stream_weight_urgency; the profile format is
// 0.40.0 for them), and post_quantum "mlkem" — X25519MLKEM768 in a hello
// that lacks it, with the edit named in the fingerprint (hello_edits).
// 0.40.1: a patch — the newest Apple profiles (Firefox for macOS, Safari
// 27.2, Chrome, Firefox and Edge on the iPhone) and WebKit's family for
// every iOS profile. Nothing new in the ABI.
// 0.41.0: the stream a connection's first request goes on
// (http2.first_stream_id: 3 for Gecko and okhttp) and the hello of a
// retry (tls.retry_omits_cert_compression) — the profile format is 0.41.0
// for them — and the fingerprint's http2_frames, the HTTP/2 connection's
// opening frame by frame.
const Version = "0.41.0"

//export curlpro_version
func curlpro_version() *C.char {
	return respond(map[string]string{"version": Version}, nil)
}

//export curlpro_profiles_load_dir
func curlpro_profiles_load_dir(dir *C.char) (out *C.char) {
	defer recoverInto(&out)
	path := C.GoString(dir)
	if err := registry.LoadFS(os.DirFS(path), "."); err != nil {
		return respond(nil, err)
	}
	return respond(map[string]any{"profiles": registry.Names()}, nil)
}

// curlpro_profiles_load_bundle loads a signed profile bundle (cmd/curlpro
// bundle): path holds the gzip'd document, path+".sig" its Ed25519
// signature. It loads when the signature verifies with a key the library
// trusts — the project's, compiled in, or one of keys (base64,
// comma-separated: a channel of one's own; the binding passes
// CURLPRO_BUNDLE_KEYS, read when it calls, not when the library loaded) — and
// when no profile in it asks for a newer library than this one. All of it
// registers, or none.
//
//export curlpro_profiles_load_bundle
func curlpro_profiles_load_bundle(path, keys *C.char) (out *C.char) {
	defer recoverInto(&out)
	p := C.GoString(path)
	data, err := os.ReadFile(p)
	if err != nil {
		return respond(nil, err)
	}
	sig, err := os.ReadFile(p + ".sig")
	if err != nil {
		return respond(nil, fmt.Errorf("profile bundle: the signature: %w", err))
	}
	trusted := append([]ed25519.PublicKey(nil), profile.BundleKeys...)
	for _, s := range strings.Split(C.GoString(keys), ",") {
		if strings.TrimSpace(s) == "" {
			continue
		}
		k, err := profile.ParseBundleKey(s)
		if err != nil {
			return respond(nil, fmt.Errorf("CURLPRO_BUNDLE_KEYS: %w", err))
		}
		trusted = append(trusted, k)
	}
	b, err := profile.OpenBundle(data, sig, trusted, Version)
	if err != nil {
		return respond(nil, err)
	}
	if err := registry.LoadBundle(b); err != nil {
		return respond(nil, err)
	}
	return respond(map[string]any{
		"profiles": registry.Names(),
		"loaded":   len(b.Profiles),
		"package":  b.Package,
		"commit":   b.Commit,
		"built":    b.Built,
		"min_abi":  b.MinABI,
	}, nil)
}

// curlpro_profile_register registers a profile from JSON at runtime.
//
// This is the library's central feature: a new browser version can be added
// without waiting for a release and without rebuilding the native part.
//
//export curlpro_profile_register
func curlpro_profile_register(data *C.char) (out *C.char) {
	defer recoverInto(&out)
	if err := registry.Register([]byte(C.GoString(data))); err != nil {
		return respond(nil, err)
	}
	return respond(map[string]any{"profiles": registry.Names()}, nil)
}

// curlpro_profile_unregister removes a registered profile; one another
// profile stands on is refused. Sessions made with it keep their copy.
// data: {"profiles": [names…]}.
//
//export curlpro_profile_unregister
func curlpro_profile_unregister(name *C.char) (out *C.char) {
	defer recoverInto(&out)
	if err := registry.Unregister(C.GoString(name)); err != nil {
		return respond(nil, client.AsConfigError(err))
	}
	return respond(map[string]any{"profiles": registry.Names()}, nil)
}

// curlpro_ticket_cache_drop forgets a named ticket group (ticket_cache):
// sessions holding it keep it, new ones start empty. data: {"dropped": bool}.
//
//export curlpro_ticket_cache_drop
func curlpro_ticket_cache_drop(name *C.char) (out *C.char) {
	defer recoverInto(&out)
	return respond(map[string]any{"dropped": client.DropTicketCache(C.GoString(name))}, nil)
}

//export curlpro_profiles_list
func curlpro_profiles_list() (out *C.char) {
	defer recoverInto(&out)
	return respond(map[string]any{"profiles": registry.Names()}, nil)
}

// curlpro_profile_capabilities answers what a profile can do, without opening
// a session.
//
// Before it, the only way to learn whether a profile could serve mode="fetch"
// was to try one and read the words "fetch header" out of the error — and the
// wording of an error is explicitly not part of the API.
//
//export curlpro_profile_capabilities
func curlpro_profile_capabilities(name *C.char) (out *C.char) {
	defer recoverInto(&out)
	p, err := registry.Resolve(C.GoString(name))
	if err != nil {
		return respond(nil, client.AsConfigError(err))
	}
	return respond(p.Capabilities(), nil)
}

// curlpro_profile_get returns a profile with its inheritance resolved — the
// profile as it actually behaves, not the delta as it is stored.
//
//export curlpro_profile_get
func curlpro_profile_get(name *C.char) (out *C.char) {
	defer recoverInto(&out)
	p, err := registry.Resolve(C.GoString(name))
	if err != nil {
		return respond(nil, client.AsConfigError(err))
	}
	return respond(p, nil)
}

// profileRef is a session's profile: a registered name, or a profile given
// whole — {"based_on": …, "tls": …} — resolved for this session and never
// registered (a proxy's profile per client, which the registry would only
// accumulate).
type profileRef struct {
	name   string
	inline json.RawMessage
}

func (p *profileRef) UnmarshalJSON(b []byte) error {
	if trimmed := bytes.TrimSpace(b); len(trimmed) > 0 && trimmed[0] == '{' {
		p.inline = append(json.RawMessage(nil), trimmed...)
		return nil
	}
	return json.Unmarshal(b, &p.name)
}

func (p profileRef) resolve() (*profile.Profile, error) {
	if p.inline != nil {
		return registry.ResolveInline(p.inline)
	}
	return registry.Resolve(p.name)
}

type sessionConfig struct {
	Profile            profileRef `json:"profile"`
	InsecureSkipVerify bool       `json:"insecure_skip_verify"`
	TimeoutMS          int        `json:"timeout_ms"`
	Proxy              string     `json:"proxy"`
	DefaultHeaders     bool       `json:"default_headers"`
	HeaderOrder        []string   `json:"header_order"`
	FollowRedirects    bool       `json:"follow_redirects"`
	MaxRedirects       int        `json:"max_redirects"`
	Cookies            bool       `json:"cookies"`
	ForceHTTP1         bool       `json:"force_http1"`
	// PostQuantum: absent or true sends the profile's own key shares, false
	// drops the hybrid group, "mlkem" puts X25519MLKEM768 into a hello that
	// lacks it (0.40).
	PostQuantum       json.RawMessage `json:"post_quantum"`
	Resume            bool            `json:"resume"`
	HTTP3             bool            `json:"http3"`
	MaxIdleConns      int             `json:"max_idle_conns"`
	IdleConnTimeoutMS int             `json:"idle_conn_timeout_ms"`
	ConnectTimeoutMS  int             `json:"connect_timeout_ms"`
	ResponseTimeoutMS int             `json:"response_timeout_ms"`
	// Decompress: absent or true decodes bodies, false hands them over as
	// they came (Content-Encoding and Content-Length kept).
	Decompress *bool `json:"decompress"`
	// TicketCache names a group of sessions that share TLS tickets.
	TicketCache string `json:"ticket_cache"`
	// IdleTimeoutMS cuts a body that stops arriving; 0 is none.
	IdleTimeoutMS int `json:"idle_timeout_ms"`
	// ExpectContinueMS is how long a body announced with Expect:
	// 100-continue waits for the 100: absent, a second; 0, not at all.
	ExpectContinueMS *int   `json:"expect_continue_ms"`
	CACert           string `json:"ca_cert"`
	ClientCert       string `json:"client_cert"`
	ClientKey        string `json:"client_key"`
	TrustEnv         bool   `json:"trust_env"`
	MaxResponseSize  int64  `json:"max_response_size"`
	// AltSvc is a pointer because a missing field means "enabled".
	AltSvc  *bool             `json:"alt_svc"`
	Resolve map[string]string `json:"resolve"`
	// ResolveViaProxy: "name" (default) or "ip" — what resolve does
	// behind a proxy.
	ResolveViaProxy string `json:"resolve_via_proxy"`
	// LocalAddress: the IP connections leave from (0.36).
	LocalAddress string `json:"local_address"`
	// Dial: "caller" asks the caller for every connection, TCP (0.37) and
	// QUIC's UDP (0.38) (callerdial.go); absent, the system's.
	Dial      string `json:"dial"`
	IPVersion string `json:"ip_version"`
	// DNS: "" the system's servers for HTTPS records, "off", servers, or a
	// DoH URL (internal/client/dns.go).
	DNS string `json:"dns"`
	// KeepAlive is a pointer because a missing field means "enabled".
	// An old Python with a fresh DLL must not silently end up reopening a
	// connection for every request.
	KeepAlive *bool      `json:"keep_alive"`
	Retry     *retryJSON `json:"retry"`
	// Mode: "navigate", "fetch" or "auto" (empty) — see client.Options.Mode.
	Mode string `json:"mode"`
	// Page is the initiator URL — see client.Options.Page. Empty means none.
	Page string `json:"page"`
	// TopLevel is the address bar's page when Page is a frame's document —
	// see client.Options.TopLevel. Empty takes the page.
	TopLevel string `json:"top_level"`
	// Cache switches the HTTP cache on; null keeps it off.
	Cache *cacheJSON `json:"cache"`
	// Credentials is the fetch credentials mode — see client.Options.Credentials.
	Credentials string `json:"credentials"`
	// SameSite is a pointer because a missing field means "apply the rules":
	// an old Python with a fresh DLL must not silently send every cookie.
	SameSite *bool `json:"samesite"`
	// Preflight: the same, for the CORS preflight — missing means "send it".
	Preflight *bool `json:"preflight"`
	// Device is a device name from the profile's devices section, or "random".
	Device string `json:"device"`
	// Devices overrides the profile's device list.
	Devices []profile.Device `json:"devices"`
}

// cacheJSON configures the session's cache: its size (0 is the default for
// where it lives) and a directory to keep it in ("" keeps it in memory).
type cacheJSON struct {
	MaxBytes int64  `json:"max_bytes"`
	Dir      string `json:"dir"`
}

func (c *cacheJSON) toOptions() *client.CacheOptions {
	if c == nil {
		return nil
	}
	return &client.CacheOptions{MaxBytes: c.MaxBytes, Dir: c.Dir}
}

// retryJSON describes the retry policy.
type retryJSON struct {
	Attempts int      `json:"attempts"`
	Statuses []int    `json:"statuses"`
	Methods  []string `json:"methods"`
	// Absent means the library's default; 0 means no pause at all — it used
	// to mean the default too, and retry_backoff=0 slept 200 ms.
	BackoffMS         *int `json:"backoff_ms"`
	MaxBackoffMS      *int `json:"max_backoff_ms"`
	RespectRetryAfter bool `json:"respect_retry_after"`
}

// toPolicy turns JSON into a policy. A missing object (null) means "take the
// session's"; an object with zero attempts means "no retries". Zero used to
// collapse into nil, and a request could not switch off the session's retries.
func (r *retryJSON) toPolicy() *client.RetryPolicy {
	if r == nil {
		return nil
	}
	attempts := r.Attempts
	if attempts < 0 {
		attempts = 0
	}
	return &client.RetryPolicy{
		Attempts:          attempts,
		Statuses:          r.Statuses,
		Methods:           r.Methods,
		Backoff:           pause(r.BackoffMS),
		MaxBackoff:        pause(r.MaxBackoffMS),
		RespectRetryAfter: r.RespectRetryAfter,
	}
}

// expectContinue maps expect_continue_ms onto Options: absent is the
// default second (0 there), 0 is no wait (negative there).
func expectContinue(ms *int) time.Duration {
	switch {
	case ms == nil:
		return 0
	case *ms <= 0:
		return -1
	default:
		return time.Duration(*ms) * time.Millisecond
	}
}

//export curlpro_session_new
func curlpro_session_new(cfg *C.char) (out *C.char) {
	defer recoverInto(&out)
	var c sessionConfig
	if err := json.Unmarshal([]byte(C.GoString(cfg)), &c); err != nil {
		return respond(nil, fmt.Errorf("parsing configuration: %w", err))
	}
	p, err := c.Profile.resolve()
	if err != nil {
		// A name that is not registered is the caller's mistake, permanent:
		// retrying it a minute later finds the same nothing.
		return respond(nil, client.AsConfigError(err))
	}
	sid := new(atomic.Int64)
	var dialer func(context.Context, string, string) (net.Conn, error)
	var dialUDP func(context.Context, string, string) (net.PacketConn, net.Addr, error)
	switch c.Dial {
	case "":
	case "caller":
		dialer, dialUDP = callerDialer(sid), callerUDPDialer(sid)
	default:
		return respond(nil, client.CodeError(client.CodeConfiguration,
			fmt.Errorf("dial %q: \"caller\" or absent", c.Dial)))
	}
	var noPQ, mlkem bool
	switch pq := strings.TrimSpace(string(c.PostQuantum)); pq {
	case "", "null", "true":
	case "false":
		noPQ = true
	case `"mlkem"`:
		mlkem = true
	default:
		return respond(nil, client.CodeError(client.CodeConfiguration,
			fmt.Errorf("post_quantum %s: true, false or \"mlkem\"", pq)))
	}
	s, err := client.New(p, client.Options{
		Dialer:                dialer,
		DialUDP:               dialUDP,
		InsecureSkipVerify:    c.InsecureSkipVerify,
		Timeout:               time.Duration(c.TimeoutMS) * time.Millisecond,
		Proxy:                 c.Proxy,
		DefaultHeaders:        c.DefaultHeaders,
		HeaderOrder:           c.HeaderOrder,
		FollowRedirects:       c.FollowRedirects,
		MaxRedirects:          c.MaxRedirects,
		Cookies:               c.Cookies,
		ForceHTTP1:            c.ForceHTTP1,
		DisablePostQuantum:    noPQ,
		ForceMLKEM:            mlkem,
		Resume:                c.Resume,
		HTTP3:                 c.HTTP3,
		ConnectTimeout:        time.Duration(c.ConnectTimeoutMS) * time.Millisecond,
		ResponseTimeout:       time.Duration(c.ResponseTimeoutMS) * time.Millisecond,
		IdleTimeout:           time.Duration(c.IdleTimeoutMS) * time.Millisecond,
		DisableDecompression:  c.Decompress != nil && !*c.Decompress,
		TicketCache:           c.TicketCache,
		ExpectContinueTimeout: expectContinue(c.ExpectContinueMS),
		CACert:                c.CACert,
		ClientCert:            c.ClientCert,
		ClientKey:             c.ClientKey,
		TrustEnv:              c.TrustEnv,
		MaxResponseSize:       c.MaxResponseSize,
		DisableAltSvc:         c.AltSvc != nil && !*c.AltSvc,
		Resolve:               c.Resolve,
		ResolveViaProxy:       c.ResolveViaProxy,
		LocalAddress:          c.LocalAddress,
		IPVersion:             c.IPVersion,
		DNS:                   c.DNS,
		DisableKeepAlive:      c.KeepAlive != nil && !*c.KeepAlive,
		MaxIdleConns:          c.MaxIdleConns,
		IdleConnTimeout:       time.Duration(c.IdleConnTimeoutMS) * time.Millisecond,
		Retry:                 c.Retry.toPolicy(),
		Mode:                  c.Mode,
		Page:                  c.Page,
		TopLevel:              c.TopLevel,
		Cache:                 c.Cache.toOptions(),
		Credentials:           c.Credentials,
		DisableSameSite:       c.SameSite != nil && !*c.SameSite,
		DisablePreflight:      c.Preflight != nil && !*c.Preflight,
		Device:                c.Device,
		Devices:               c.Devices,
	})
	if err != nil {
		return respond(nil, err)
	}

	id := nextID.Add(1)
	sid.Store(id)
	sessionsMu.Lock()
	sessions[id] = s
	sessionsMu.Unlock()
	return respond(map[string]any{"session": id}, nil)
}

// curlpro_session_cookies returns the session cookies.
//
// The jar inside the client is not exposed: it only yields the name-value pair
// for one address. Here the records are complete, with domain, path and expiry,
// so a session can be saved and continued in another run.
//
//export curlpro_session_cookies
func curlpro_session_cookies(id C.longlong) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	return respond(map[string]any{"cookies": s.Cookies()}, nil)
}

// curlpro_session_cache_info reports the session's cache: what it holds and
// how it has served. enabled is false for a session without one.
//
//export curlpro_session_cache_info
func curlpro_session_cache_info(id C.longlong) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	return respond(s.CacheStats(), nil)
}

// curlpro_session_clear_cache empties the session's cache, on disk too.
//
//export curlpro_session_clear_cache
func curlpro_session_clear_cache(id C.longlong) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	s.ClearCache()
	return respond(map[string]any{"cleared": true}, nil)
}

// curlpro_session_fingerprint reports what a server would see, without sending
// anything.
//
// Until this existed the answer came only from an oracle, which made every check
// depend on someone else's service being up.
//
//export curlpro_session_fingerprint
func curlpro_session_fingerprint(id C.longlong, url *C.char) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	fp, err := s.Fingerprint(C.GoString(url))
	if err != nil {
		return respond(nil, err)
	}
	return respond(fp, nil)
}

// previewJSON asks what one request's headers would be.
type previewJSON struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	// Mode, Page and Protocol are the request's own, as in a real request:
	// "" takes the session's, and for Page a null does the same while an
	// empty string means no initiator.
	Mode        string  `json:"mode"`
	Page        *string `json:"page"`
	TopLevel    *string `json:"top_level"`
	Credentials string  `json:"credentials"`
	CacheMode   string  `json:"cache_mode"`
	// Resource and CrossOrigin name a resource request's kind and its
	// crossorigin attribute, as in a real request.
	Resource    string `json:"resource"`
	CrossOrigin string `json:"crossorigin"`
	// Preflight asks for the OPTIONS a browser would send before this
	// request instead of the request's own headers; "needed": false in the
	// answer says there would be none.
	Preflight       bool     `json:"preflight"`
	Protocol        string   `json:"protocol"`
	HeaderOrder     []string `json:"header_order"`
	DefaultHeaders  *bool    `json:"default_headers"`
	SessionHeaders  *bool    `json:"session_headers"`
	SuppressHeaders []string `json:"suppress_headers"`
}

// curlpro_session_preview reports the headers a request would carry, without
// sending it.
//
// fingerprint() answers the same question for a plain GET in the session's own
// mode; this one takes the request — its method, URL, mode, page and headers —
// so "what will actually go out for this call" needs no packet capture. A
// field report had to stand up an HTTP server to see it.
//
//export curlpro_session_preview
func curlpro_session_preview(id C.longlong, spec *C.char) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	var p previewJSON
	if err := json.Unmarshal([]byte(C.GoString(spec)), &p); err != nil {
		return respond(nil, fmt.Errorf("parsing the preview request: %w", err))
	}
	req := &client.Request{
		Method:          p.Method,
		URL:             p.URL,
		Headers:         p.Headers,
		Mode:            p.Mode,
		Page:            p.Page,
		TopLevel:        p.TopLevel,
		Credentials:     p.Credentials,
		CacheMode:       p.CacheMode,
		Resource:        p.Resource,
		CrossOrigin:     p.CrossOrigin,
		Protocol:        p.Protocol,
		HeaderOrder:     p.HeaderOrder,
		DefaultHeaders:  p.DefaultHeaders,
		SessionHeaders:  p.SessionHeaders,
		SuppressHeaders: p.SuppressHeaders,
	}
	if p.Preflight {
		names, values, needed, err := s.PreviewPreflight(req)
		if err != nil {
			return respond(nil, err)
		}
		return respond(map[string]any{"names": names, "headers": values, "needed": needed}, nil)
	}
	names, values, err := s.PreviewHeaders(req)
	if err != nil {
		return respond(nil, err)
	}
	return respond(map[string]any{"names": names, "headers": values}, nil)
}

// curlpro_session_set_cookies loads cookies into the session.
//
//export curlpro_session_set_cookies
func curlpro_session_set_cookies(id C.longlong, data *C.char) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	var cs []client.Cookie
	if err := json.Unmarshal([]byte(C.GoString(data)), &cs); err != nil {
		return respond(nil, fmt.Errorf("parsing cookies: %w", err))
	}
	if err := s.SetCookies(cs); err != nil {
		return respond(nil, err)
	}
	return respond(map[string]any{"cookies": s.Cookies()}, nil)
}

// curlpro_session_clear_cookies forgets every cookie of the session.
//
//export curlpro_session_clear_cookies
func curlpro_session_clear_cookies(id C.longlong) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	if err := s.ClearCookies(); err != nil {
		return respond(nil, err)
	}
	return respond(nil, nil)
}

// curlpro_session_undo_cookies reverts the jar changes a response logged
// (its cookie_changes) — rollback_cookies after a failed expectation.
//
//export curlpro_session_undo_cookies
func curlpro_session_undo_cookies(id C.longlong, changes *C.char) (out *C.char) {
	defer recoverInto(&out)
	s, err := lookupSession(id)
	if err != nil {
		return respond(nil, err)
	}
	var list []client.CookieChange
	if err := json.Unmarshal([]byte(C.GoString(changes)), &list); err != nil {
		return respond(nil, fmt.Errorf("parsing cookie changes: %w", err))
	}
	return respond(nil, s.UndoCookies(list))
}

//export curlpro_session_close
func curlpro_session_close(id C.longlong) (out *C.char) {
	defer recoverInto(&out)
	sessionsMu.Lock()
	s, ok := sessions[int64(id)]
	delete(sessions, int64(id))
	sessionsMu.Unlock()
	if !ok {
		return respond(nil, fmt.Errorf("session %d not found", int64(id)))
	}
	s.Close()
	return respond(nil, nil)
}

// curlpro_debug_counts reports the size of every FFI registry: sessions, streams,
// sockets and calls in flight.
//
// For tests and leak hunting. A handle left registered holds a connection and is
// otherwise invisible until the process memory grows — the same reason
// curlpro_async_pending exists.
//
//export curlpro_debug_counts
func curlpro_debug_counts() (out *C.char) {
	defer recoverInto(&out)

	sessionsMu.RLock()
	nSessions := len(sessions)
	sessionsMu.RUnlock()

	streamsMu.RLock()
	nStreams := len(streams)
	streamsMu.RUnlock()

	connsMu.RLock()
	nConns := len(conns)
	connsMu.RUnlock()

	bodiesMu.Lock()
	nBodies := len(bodies)
	bodiesMu.Unlock()

	socketsMu.RLock()
	nSockets := len(sockets)
	socketsMu.RUnlock()

	asyncMu.Lock()
	nPending := len(asyncPending)
	asyncMu.Unlock()

	// Goroutines and the heap come from the same call: a leaked handle shows up
	// as goroutines long before the process memory moves.
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	return respond(map[string]any{
		"sessions":   nSessions,
		"streams":    nStreams,
		"sockets":    nSockets,
		"conns":      nConns,
		"bodies":     nBodies,
		"pending":    nPending,
		"goroutines": runtime.NumGoroutine(),
		"heap_kb":    int(mem.HeapAlloc / 1024),
	}, nil)
}

type requestJSON struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	// HeadersRaw is the whole header set as [[name, value], …], sent as
	// given: order, case (HTTP/1.1), repeats; nothing added. A value may come
	// as [name, base64, "base64"] (wirefields.go).
	HeadersRaw wireFields `json:"headers_raw"`
	// H2Priority is this request's HTTP/2 priority {weight, exclusive,
	// depends_on}, in place of the profile's.
	H2Priority *client.H2Priority `json:"h2_priority"`
	// Connection names the connection: "new" for one of its own, or the
	// id of an open one (a response's conn.id).
	Connection connectionRef `json:"connection"`
	// TargetRaw is the request-target sent as given (client.Request.TargetRaw).
	TargetRaw string `json:"target_raw"`
	// LocalAddress overrides the session's for this request (0.36).
	LocalAddress string `json:"local_address"`
	// InterimEvents: each 1xx comes to a *_start call's caller as a result
	// of the call's number before the final one (async.go).
	InterimEvents bool `json:"interim_events"`
	// ConnectProtocol makes curlpro_upgrade_open an extended CONNECT on
	// HTTP/2 with this :protocol ("websocket").
	ConnectProtocol string `json:"connect_protocol"`
	// ConnectAuthority makes curlpro_upgrade_open a plain CONNECT on HTTP/2
	// to this host:port, through the URL's origin as an HTTPS proxy.
	ConnectAuthority string         `json:"connect_authority"`
	HeaderOrder      []string       `json:"header_order"`
	DefaultHeaders   *bool          `json:"default_headers"`
	Cookies          *bool          `json:"cookies"`
	SessionHeaders   *bool          `json:"session_headers"`
	Protocol         string         `json:"protocol"`
	Multipart        *multipartJSON `json:"multipart"`
	// BodyFile streams a file instead of reading it whole into memory.
	BodyFile string `json:"body_file"`
	// BodyStream: the body is written while the request is in flight
	// (curlpro_request_body_write/_end on the request's number), not carried
	// in the frame. BodySize is its Content-Length when known; 0 is unknown.
	BodyStream bool  `json:"body_stream"`
	BodySize   int64 `json:"body_size"`

	// Per-request overrides of session settings. Pointers tell "not set" from
	// "set to zero": for a timeout and for redirects those differ.
	TimeoutMS         *int       `json:"timeout_ms"`
	ConnectTimeoutMS  *int       `json:"connect_timeout_ms"`
	ResponseTimeoutMS *int       `json:"response_timeout_ms"`
	IdleTimeoutMS     *int       `json:"idle_timeout_ms"`
	Decompress        *bool      `json:"decompress"`
	FollowRedirects   *bool      `json:"follow_redirects"`
	MaxRedirects      *int       `json:"max_redirects"`
	Retry             *retryJSON `json:"retry"`
	// Proxy: null takes the session's, "" goes directly, bypassing it.
	Proxy *string `json:"proxy"`
	// Mode overrides the header set for a single request.
	Mode string `json:"mode"`
	// Page: null takes the session's, "" means no initiator, a URL names one.
	Page *string `json:"page"`
	// TopLevel: null takes the session's, "" takes the page, a URL names
	// the address bar's page for a request made from a frame.
	TopLevel *string `json:"top_level"`
	// CacheMode is fetch()'s cache option for this request; "" is "default".
	CacheMode string `json:"cache_mode"`
	// Credentials overrides the session's fetch credentials mode; "" takes it.
	Credentials string `json:"credentials"`
	// Resource names the kind of resource the request loads ("image",
	// "script", ...) and CrossOrigin its crossorigin attribute; both empty
	// for a navigation or a fetch.
	Resource    string `json:"resource"`
	CrossOrigin string `json:"crossorigin"`
	// Preflight: null takes the session's, false sends without the OPTIONS.
	Preflight *bool `json:"preflight"`
	// SuppressHeaders names headers to leave out of this request whatever
	// set them — the Python side sends here every header given as None.
	SuppressHeaders []string `json:"suppress_headers"`
	// TrackCookies asks for the log of jar changes (rollback_cookies).
	TrackCookies bool `json:"track_cookies"`
}

// applyOverrides copies the request overrides into client.Request.
func (r requestJSON) applyOverrides(req *client.Request) {
	if r.TimeoutMS != nil {
		d := time.Duration(*r.TimeoutMS) * time.Millisecond
		req.Timeout = &d
	}
	if r.ConnectTimeoutMS != nil {
		d := time.Duration(*r.ConnectTimeoutMS) * time.Millisecond
		req.ConnectTimeout = &d
	}
	if r.ResponseTimeoutMS != nil {
		d := time.Duration(*r.ResponseTimeoutMS) * time.Millisecond
		req.ResponseTimeout = &d
	}
	if r.IdleTimeoutMS != nil {
		d := time.Duration(*r.IdleTimeoutMS) * time.Millisecond
		req.IdleTimeout = &d
	}
	req.Decompress = r.Decompress
	req.FollowRedirects = r.FollowRedirects
	req.MaxRedirects = r.MaxRedirects
	req.Retry = r.Retry.toPolicy()
	req.Proxy = r.Proxy
	req.Mode = r.Mode
	req.Page = r.Page
	req.TopLevel = r.TopLevel
	req.CacheMode = r.CacheMode
	req.Credentials = r.Credentials
	req.Resource = r.Resource
	req.CrossOrigin = r.CrossOrigin
	req.Preflight = r.Preflight
}

// toRequest builds a client.Request out of a frame.
func (r requestJSON) toRequest(body []byte) (*client.Request, error) {
	req := &client.Request{
		Method:           r.Method,
		URL:              r.URL,
		Headers:          r.Headers,
		HeadersRaw:       r.HeadersRaw,
		H2Priority:       r.H2Priority,
		NewConnection:    r.Connection.fresh,
		ConnectionID:     r.Connection.id,
		ConnectProtocol:  r.ConnectProtocol,
		ConnectAuthority: r.ConnectAuthority,
		TargetRaw:        r.TargetRaw,
		LocalAddress:     r.LocalAddress,
		Body:             body,
		BodyFile:         r.BodyFile,
		HeaderOrder:      r.HeaderOrder,
		DefaultHeaders:   r.DefaultHeaders,
		Cookies:          r.Cookies,
		SessionHeaders:   r.SessionHeaders,
		SuppressHeaders:  r.SuppressHeaders,
		Protocol:         r.Protocol,
		TrackCookies:     r.TrackCookies,
	}
	r.applyOverrides(req)
	if r.InterimEvents {
		// A placeholder: a *_start call puts its sender here once it has its
		// number (withInterimEvents); a blocking call has nobody to tell.
		req.OnInterim = func(client.Interim) {}
	}
	if r.BodyStream {
		if len(body) > 0 || r.BodyFile != "" || r.Multipart != nil {
			return nil, client.CodeError(client.CodeConfiguration, fmt.Errorf(
				"body_stream with a body in the frame, a body_file or a multipart form: pass one body"))
		}
		req.BodySize = r.BodySize
	}
	if r.Multipart != nil {
		form, err := splitFiles(r.Multipart, body)
		if err != nil {
			return nil, err
		}
		req.Multipart = form
		req.Body = nil
	}
	return req, nil
}

// connectionRef is a request's connection field: "new", or a number.
type connectionRef struct {
	fresh bool
	id    uint64
}

func (c *connectionRef) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		switch s {
		case "new":
			c.fresh = true
		case "":
		default:
			return fmt.Errorf(`connection: "new" or a connection's id, got %q`, s)
		}
		return nil
	}
	if string(b) == "null" {
		return nil
	}
	if err := json.Unmarshal(b, &c.id); err != nil || c.id == 0 {
		return fmt.Errorf(`connection: "new" or a connection's id, got %s`, b)
	}
	return nil
}

// multipartJSON describes the form. File contents travel in the binary part of
// the frame instead: their lengths are listed in file_sizes, in the files order.
type multipartJSON struct {
	Fields    map[string]string `json:"fields"`
	Order     []string          `json:"order"`
	Files     []fileJSON        `json:"files"`
	FileSizes []int             `json:"file_sizes"`
}

type fileJSON struct {
	Field       string `json:"field"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
}

// splitFiles cuts the binary part of a frame into file contents by declared length.
func splitFiles(m *multipartJSON, blob []byte) (*client.MultipartForm, error) {
	form := &client.MultipartForm{
		Fields: m.Fields,
		Order:  m.Order,
		Files:  make([]client.FormFile, 0, len(m.Files)),
	}
	if len(m.Files) != len(m.FileSizes) {
		return nil, fmt.Errorf("multipart describes %d files but %d lengths", len(m.Files), len(m.FileSizes))
	}
	offset := 0
	for i, f := range m.Files {
		size := m.FileSizes[i]
		if size < 0 || offset+size > len(blob) {
			return nil, fmt.Errorf("file %q runs past the end of the frame data", f.Filename)
		}
		form.Files = append(form.Files, client.FormFile{
			Field:       f.Field,
			Filename:    f.Filename,
			ContentType: f.ContentType,
			Content:     blob[offset : offset+size],
		})
		offset += size
	}
	return form, nil
}

type responseJSON struct {
	Status  int                 `json:"status"`
	Proto   string              `json:"proto"`
	Headers map[string][]string `json:"headers"`
	// HeadersRaw is the header block as it came off the wire: [[name,
	// value], …] in the server's order and case, a repeated field once per
	// line, a value that is not UTF-8 as [name, base64, "base64"]. Absent
	// for a response from the cache.
	HeadersRaw wireFields        `json:"headers_raw,omitempty"`
	URL        string            `json:"url"`
	BodyLen    int               `json:"body_len"`
	History    []client.Redirect `json:"history,omitempty"`
	// Preflights are the CORS preflights sent before the request, in order.
	Preflights []client.Preflight `json:"preflights,omitempty"`
	// CookieChanges is the log a rollback undoes (track_cookies).
	CookieChanges []client.CookieChange `json:"cookie_changes,omitempty"`
	// Cache is how the session's cache served the response: "hit",
	// "revalidated", "miss", or absent when it took no part.
	Cache string `json:"cache,omitempty"`
	// Trailers are the fields sent after the body ({name: [values]}, as
	// headers): gRPC's grpc-status and grpc-message. Absent when none came.
	Trailers map[string][]string `json:"trailers,omitempty"`
	// TrailersRaw is the trailer block as it came, as headers_raw is the
	// header block (0.35). Absent when none came.
	TrailersRaw wireFields `json:"trailers_raw,omitempty"`
	// Interim are the 1xx responses before the final one, in order.
	Interim []client.Interim `json:"interim,omitempty"`
	// Conn is the connection the response came over; Timing its wait.
	Conn   *client.ConnInfo `json:"conn,omitempty"`
	Timing *client.Timing   `json:"timing,omitempty"`
}

// pause turns a millisecond setting into a duration: nil keeps the policy's
// default (a zero duration), an explicit 0 is the shortest pause there is.
func pause(ms *int) time.Duration {
	switch {
	case ms == nil:
		return 0
	case *ms <= 0:
		return time.Nanosecond
	}
	return time.Duration(*ms) * time.Millisecond
}

// Bodies travel as binary, separately from the JSON.
//
// A body used to ride as a string inside the JSON, which was not merely slow:
// arbitrary bytes are not valid UTF-8, so the response was corrupted. A request
// for 10,000 random bytes returned 18,502 — the data grew during re-encoding.
//
// Frame layout: [uint32 LE JSON length][JSON][raw body].
const frameHeaderLen = 4

// maxFrame is the largest frame the C int length can carry. A response past it
// used to wrap: 2 GiB came back as a negative length, 4 GiB as a small positive
// one and a truncated body marked ok. Such a body is read as a stream.
const maxFrame = math.MaxInt32

// tooBigForFrame is the error that takes the place of such a body.
func tooBigForFrame(n int) result {
	return result{Code: "too_large", Error: fmt.Sprintf(
		"response of %d bytes does not fit one call (the limit is 2 GiB): read it as a stream", n)}
}

func encodeFrame(meta any, body []byte) (*C.char, C.int) {
	js, err := json.Marshal(meta)
	if err != nil {
		js, _ = json.Marshal(result{Error: "encoding: " + err.Error()})
	}
	if frameHeaderLen+len(js)+len(body) > maxFrame {
		js, _ = json.Marshal(tooBigForFrame(len(body)))
		body = nil
	}
	total := frameHeaderLen + len(js) + len(body)

	buf := C.malloc(C.size_t(total))
	out := unsafe.Slice((*byte)(buf), total)
	binary.LittleEndian.PutUint32(out[:frameHeaderLen], uint32(len(js)))
	copy(out[frameHeaderLen:], js)
	copy(out[frameHeaderLen+len(js):], body)
	return (*C.char)(buf), C.int(total)
}

func decodeFrame(p *C.char, n C.int) (meta []byte, body []byte, err error) {
	if n < frameHeaderLen {
		return nil, nil, fmt.Errorf("frame is shorter than its header: %d bytes", int(n))
	}
	raw := C.GoBytes(unsafe.Pointer(p), n)
	metaLen := int(binary.LittleEndian.Uint32(raw[:frameHeaderLen]))
	if frameHeaderLen+metaLen > len(raw) {
		return nil, nil, fmt.Errorf("JSON length (%d) runs past the frame (%d)", metaLen, len(raw))
	}
	return raw[frameHeaderLen : frameHeaderLen+metaLen], raw[frameHeaderLen+metaLen:], nil
}

// respondFrame is respond's counterpart for responses that carry a body.
func respondFrame(data any, body []byte, err error) (*C.char, C.int) {
	var r result
	if err != nil {
		r.Error = err.Error()
		r.Code = string(client.Code(err))
		r.Details = errorDetails(err)
		return encodeFrame(r, nil)
	}
	r.OK = true
	if data != nil {
		enc, mErr := json.Marshal(data)
		if mErr != nil {
			r.OK, r.Error = false, "encoding response: "+mErr.Error()
			return encodeFrame(r, nil)
		}
		r.Data = enc
	}
	return encodeFrame(r, body)
}

// framed runs an export body with a framed response: it writes the length into
// outLen and turns a panic into an error envelope.
func framed(outLen *C.int, f func() (*C.char, C.int)) (out *C.char) {
	var n C.int
	defer func() {
		if r := recover(); r != nil {
			out, n = respondFrame(nil, nil, fmt.Errorf("internal library error: %v", r))
		}
		if outLen != nil {
			*outLen = n
		}
	}()
	out, n = f()
	return out
}

// curlpro_request takes and returns a frame [uint32 len JSON][JSON][body].
// The returned frame length is written to outLen; free it with curlpro_free.
//
//export curlpro_request
func curlpro_request(id C.longlong, frame *C.char, frameLen C.int, outLen *C.int) *C.char {
	return framed(outLen, func() (*C.char, C.int) {
		sessionsMu.RLock()
		s, ok := sessions[int64(id)]
		sessionsMu.RUnlock()
		if !ok {
			return respondFrame(nil, nil, fmt.Errorf("session %d not found", int64(id)))
		}

		meta, body, err := decodeFrame(frame, frameLen)
		if err != nil {
			return respondFrame(nil, nil, err)
		}
		var r requestJSON
		if err := json.Unmarshal(meta, &r); err != nil {
			return respondFrame(nil, nil, fmt.Errorf("parsing request: %w", err))
		}
		req, err := r.toRequest(body)
		if err != nil {
			return respondFrame(nil, nil, err)
		}

		if streamedBody(meta) {
			return respondFrame(nil, nil, errStreamedNeedsStart)
		}
		resp, err := s.Do(req)
		if err != nil {
			return respondFrame(nil, nil, err)
		}
		return respondFrame(responseJSON{
			Status:        resp.Status,
			Proto:         resp.Proto,
			Headers:       resp.Headers,
			HeadersRaw:    resp.RawHeaders,
			URL:           resp.URL,
			BodyLen:       len(resp.Body),
			CookieChanges: resp.CookieChanges,
			Cache:         resp.Cache,
			History:       resp.History,
			Preflights:    resp.Preflights,
			Trailers:      resp.Trailers,
			TrailersRaw:   resp.TrailersRaw,
			Interim:       resp.Interim,
			Conn:          resp.Conn,
			Timing:        resp.Timing,
		}, resp.Body, nil)
	})
}

func main() {}
