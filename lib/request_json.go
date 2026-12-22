//go:build cgo

package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/curlpro/curlpro/internal/client"
)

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
	TopLevel        *string                    `json:"top_level"`
	CookiePartition *client.CookiePartitionKey `json:"cookie_partition"`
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
	req.CookiePartition = r.CookiePartition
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
