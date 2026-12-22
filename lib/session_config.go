//go:build cgo

package main

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/curlpro/curlpro/internal/client"
	"github.com/curlpro/curlpro/internal/profile"
)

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
	TopLevel        string                     `json:"top_level"`
	CookiePartition *client.CookiePartitionKey `json:"cookie_partition"`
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
