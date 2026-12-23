package profile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

type fundataBit bool

func (b *fundataBit) UnmarshalJSON(raw []byte) error {
	switch string(raw) {
	case "true", "1":
		*b = true
	case "false", "0":
		*b = false
	default:
		return fmt.Errorf("expected a boolean or 0/1")
	}
	return nil
}

type fundataConfig struct {
	FundataTLS
	HTTPVersion string   `json:"httpversion"`
	Headers     []string `json:"http_headers"`
	Hints       []string `json:"client_hints"`
	Orders      struct {
		Navigate []string `json:"navigate"`
		Other    []string `json:"other"`
	} `json:"sec_fetch_mode_header_order"`
	Settings   string     `json:"http2_settings"`
	Window     uint32     `json:"http2_window_update"`
	Pseudo     string     `json:"http2_pseudo_headers_order"`
	NoPriority fundataBit `json:"http2_no_priority"`
	Weight     uint16     `json:"http2_stream_weight"`
	Exclusive  fundataBit `json:"http2_stream_exclusive"`
	Split      bool       `json:"split_cookies"`
	JA4        string     `json:"ja4_hash"`
	H2Hash     string     `json:"http2_hash"`
}

var fundataUA = regexp.MustCompile(`\b(Chrome|Firefox|Edg|Version)/(\d{1,3})\.`)

// FromFundata converts the export into an independent profile. It does not
// select a nearby browser or require the global catalog to be loaded.
func FromFundata(data []byte) (*Profile, error) {
	var f fundataConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fundataError("JSON fields or types")
	}
	if f.HTTPVersion != "2" && f.HTTPVersion != "1.1" {
		return nil, fundataError("httpversion")
	}
	tls, err := f.FundataTLS.build(f.HTTPVersion)
	if err != nil {
		return nil, err
	}
	nav, err := fundataHeaders(f.Headers, false)
	if err != nil {
		return nil, err
	}
	if nav["user-agent"] == "" {
		return nil, fundataError("http_headers User-Agent")
	}
	hints, err := fundataHeaders(f.Hints, true)
	if err != nil {
		return nil, err
	}
	name := "fundata-browser"
	m := fundataUA.FindStringSubmatch(nav["user-agent"])
	if len(m) > 0 {
		family := strings.ToLower(m[1])
		if family == "version" {
			family = "safari"
		}
		if family == "edg" {
			family = "edge"
		}
		system := "windows"
		switch {
		case strings.Contains(nav["user-agent"], "Android"):
			system = "android"
		case strings.Contains(nav["user-agent"], "iPhone"):
			system = "ios"
		case strings.Contains(nav["user-agent"], "Macintosh"):
			system = "macos"
		case strings.Contains(nav["user-agent"], "Linux"):
			system = "linux"
		}
		name = family + "-" + m[2] + "-" + system + "-fundata"
	}
	p := &Profile{Name: name, TLS: tls, Source: &SourceSpec{Kind: "transcribed", From: "fundata.fun",
		Note: "TLS and HTTP settings imported from section 05; session-local dynamic Client Hints."}}
	p.Headers.UserAgent = nav["user-agent"]
	if len(f.Orders.Navigate) == 0 {
		for _, line := range f.Headers {
			key, _, _ := strings.Cut(line, ":")
			f.Orders.Navigate = append(f.Orders.Navigate, key)
		}
	}
	p.Headers.Order, p.HTTP1.Order, _, err = fundataOrder(f.Orders.Navigate, nav, false)
	if err != nil {
		return nil, err
	}
	p.HTTP1.Connection = nav["connection"]
	if p.HTTP1.Connection != "" && p.HTTP1.Connection != "keep-alive" && p.HTTP1.Connection != "close" {
		return nil, fundataError("Connection")
	}
	p.ClientHints.Values = hints
	p.ClientHints.ExactValues = new(bool)
	*p.ClientHints.ExactValues = true
	for _, h := range p.Headers.Order {
		p.ClientHints.Order = append(p.ClientHints.Order, HeaderPair{Key: h.Key})
	}
	if len(f.Orders.Other) > 0 {
		fetch := map[string]string{"accept": "*/*", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"}
		p.Fetch.Order, p.Fetch.HTTP1Order, p.Fetch.CustomAnchor, err = fundataOrder(f.Orders.Other, fetch, true)
		if err != nil {
			return nil, err
		}
		for _, h := range p.Fetch.Order {
			p.ClientHints.FetchOrder = append(p.ClientHints.FetchOrder, HeaderPair{Key: h.Key})
		}
	}
	if f.HTTPVersion == "2" {
		if f.Window == 0 || f.Window > 2147483647 || len(f.Pseudo) != 4 || f.Weight > 256 ||
			!bool(f.NoPriority) && f.Weight == 0 {
			return nil, fundataError("http2_window_update or priority")
		}
		pseudo := map[rune]string{'m': ":method", 'a': ":authority", 's': ":scheme", 'p': ":path"}
		for _, k := range f.Pseudo {
			v := pseudo[k]
			if v == "" || slices.Contains(p.HTTP2.PseudoOrder, v) {
				return nil, fundataError("http2_pseudo_headers_order")
			}
			p.HTTP2.PseudoOrder = append(p.HTTP2.PseudoOrder, v)
		}
		if len(f.Settings) == 0 || len(f.Settings) > 4096 {
			return nil, fundataError("http2_settings")
		}
		seen := map[uint64]bool{}
		for _, part := range strings.Split(f.Settings, ";") {
			key, val, ok := strings.Cut(strings.TrimSpace(part), ":")
			id, e1 := strconv.ParseUint(key, 10, 16)
			value, e2 := strconv.ParseUint(val, 10, 32)
			if !ok || e1 != nil || e2 != nil || id == 0 || seen[id] ||
				(id == 2 || id == 8 || id == 9) && value > 1 || id == 4 && value > 2147483647 ||
				id == 5 && (value < 16384 || value > 16777215) {
				return nil, fundataError("http2_settings")
			}
			seen[id] = true
			p.HTTP2.Settings = append(p.HTTP2.Settings, Setting{ID: uint16(id), Value: uint32(value)})
		}
		weight := f.Weight
		if f.NoPriority {
			weight = 0
		}
		exclusive, disableSplit := bool(f.Exclusive) && !bool(f.NoPriority), !f.Split
		p.HTTP2.StreamWeight, p.HTTP2.StreamExclusive, p.HTTP2.DisableCookieSplit = &weight, &exclusive, &disableSplit
		p.HTTP2.ConnectionWindowUpdate = f.Window
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func publicFundataHeader(key string, slot bool) bool {
	if !httpguts.ValidHeaderFieldName(key) {
		return false
	}
	if strings.HasPrefix(key, "sec-ch-") || strings.HasPrefix(key, "sec-fetch-") {
		return true
	}
	if slices.Contains(strings.Fields("user-agent accept accept-encoding accept-language accept-charset cache-control connection content-type pragma priority upgrade-insecure-requests dnt sec-gpc device-memory dpr viewport-width viewport-height rtt downlink ect save-data"), key) {
		return true
	}
	return slot && slices.Contains(strings.Fields("host content-length origin referer cookie if-none-match if-modified-since"), key)
}

func fundataHeaders(lines []string, hints bool) (map[string]string, error) {
	out := map[string]string{}
	if len(lines) > 256 {
		return nil, fundataError("headers")
	}
	for _, line := range lines {
		key, value, ok := strings.Cut(line, ":")
		key = strings.ToLower(key)
		if strings.ContainsAny(value, "\r\n") || len(line) > 16384 {
			return nil, fundataError("headers")
		}
		value = strings.TrimSpace(value)
		_, duplicate := out[key]
		if !ok || duplicate || value == "" || !publicFundataHeader(key, false) || !httpguts.ValidHeaderFieldValue(value) {
			return nil, fundataError("headers")
		}
		if strings.Contains(value, "#random-") {
			if !hints || !hintTokenOK(key, value) {
				return nil, fundataError("client_hints random token")
			}
		}
		if strings.Contains(value, "[[") || strings.Contains(value, "{{") {
			return nil, fundataError("headers")
		}
		out[key] = value
	}
	return out, nil
}

func fundataOrder(names []string, values map[string]string, fetch bool) ([]HeaderPair, []string, string, error) {
	seen := map[string]bool{}
	pairs := []HeaderPair{}
	h1 := []string{"Host"}
	anchor := ""
	if len(names) == 0 || len(names) > 256 {
		return nil, nil, "", fundataError("header order")
	}
	for i, name := range names {
		key := strings.ToLower(name)
		if seen[key] {
			return nil, nil, "", fundataError("header order")
		}
		seen[key] = true
		if key == "#custom#" && fetch && i+1 < len(names) {
			anchor = strings.ToLower(names[i+1])
			if anchor == "host" || anchor == "connection" {
				return nil, nil, "", fundataError("header order")
			}
			continue
		}
		if !publicFundataHeader(key, true) {
			return nil, nil, "", fundataError("header order")
		}
		if key == "host" {
			continue
		}
		h1 = append(h1, name)
		if key == "connection" {
			continue
		}
		v := values[key]
		if key == "user-agent" {
			v = ""
		}
		pairs = append(pairs, HeaderPair{Key: key, Value: v})
	}
	if !seen["user-agent"] {
		return nil, nil, "", fundataError("header order User-Agent")
	}
	for key := range values {
		if !seen[key] {
			return nil, nil, "", fundataError("header order")
		}
	}
	return pairs, h1, anchor, nil
}
