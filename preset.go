package curlpro

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/curlpro/curlpro/internal/client"
	"github.com/curlpro/curlpro/internal/profile"
	"golang.org/x/net/http/httpguts"
)

// MaxPresetBytes limits a single JSON import, including any export envelope.
const MaxPresetBytes = 1 << 20

// Preset holds a private, resolved browser profile. It does not reserve a
// global name. Clients can share a Preset without sharing session state.
type Preset struct {
	spec *profile.Profile
}

// Name is the label stored in the preset, or "inline" for unnamed profiles.
func (p *Preset) Name() string {
	if p == nil || p.spec == nil {
		return ""
	}
	return p.spec.Name
}

// DeviceNames lists the device choices after inheritance.
func (p *Preset) DeviceNames() []string {
	if p == nil || p.spec == nil {
		return nil
	}
	names := make([]string, len(p.spec.Devices))
	for i, d := range p.spec.Devices {
		names[i] = d.Name
	}
	return names
}

// NewSession opens an independent session using the snapshot taken at import.
func (p *Preset) NewSession(opts Options) (*Session, error) {
	if p == nil || p.spec == nil {
		return nil, presetError("empty preset")
	}
	return client.New(p.spec, opts)
}

// ForClient returns a private snapshot with dynamic header hints sampled once.
// Sessions opened from it retain those values across transport replacement.
// Call this separately for each logical client, not once for a shared catalog.
func (p *Preset) ForClient() *Preset {
	if p == nil || p.spec == nil {
		return p
	}
	return &Preset{spec: p.spec.ForSession()}
}

func presetError(reason string) error {
	return client.AsConfigError(fmt.Errorf("browser preset: %s", reason))
}

// ImportPreset accepts a curlPro profile, a Fundata section 05 JSON export,
// or the {profile, notes} envelope.
// A based_on parent must already be loaded. Resolution and validation are
// offline and never add or replace an entry in Profiles, including on failure.
// Keep request credentials out of exports. Empty header slots are supported.
func ImportPreset(data []byte) (*Preset, error) {
	if len(data) > MaxPresetBytes {
		return nil, presetError("file exceeds 1 MiB")
	}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) || !json.Valid(data) {
		return nil, presetError("expected one UTF-8 JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkPresetKeys(dec, 0); err != nil {
		return nil, presetError(err.Error())
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, presetError("invalid JSON")
	}
	if raw, ok := obj["profile"]; ok {
		var notes []string
		if len(raw) == 0 || raw[0] != '{' || len(obj) > 2 || (len(obj) == 2 && (obj["notes"] == nil || json.Unmarshal(obj["notes"], &notes) != nil)) {
			return nil, presetError("expected a profile object and optional notes")
		}
		data = raw
		obj = make(map[string]json.RawMessage)
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, presetError("invalid profile object")
		}
	}
	// Never echo untrusted input or captured values to a caller's log.
	var spec *profile.Profile
	var err error
	if _, ok := obj["httpversion"]; ok {
		spec, err = profile.FromFundata(data)
		if err != nil {
			return nil, presetError(err.Error())
		}
	} else {
		spec, err = registry.ResolveInline(data)
	}
	if err != nil {
		return nil, presetError("invalid profile, unsupported fields or unavailable based_on parent")
	}
	if strings.TrimSpace(spec.Name) != spec.Name || len(spec.Name) > 128 || strings.ContainsAny(spec.Name, "[]{}") || strings.IndexFunc(spec.Name, unicode.IsControl) >= 0 {
		return nil, presetError("invalid profile name")
	}
	if !presetHeadersOK(spec) {
		return nil, presetError("use only public browser header defaults and leave private header values empty")
	}
	if _, err := profile.BuildSpec(spec); err != nil {
		return nil, presetError("invalid TLS description")
	}
	return &Preset{spec: spec}, nil
}

// Check each object independently before encoding/json can merge repeated
// members. Struct field matching in encoding/json is case insensitive.
func checkPresetKeys(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds 64 levels")
	}
	tok, err := d.Token()
	if err != nil {
		return errors.New("invalid JSON")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	var keys map[string]bool
	if delim == '{' {
		keys = make(map[string]bool)
	}
	for d.More() {
		if keys != nil {
			t, err := d.Token()
			name, ok := t.(string)
			if err != nil || !ok {
				return errors.New("invalid object member")
			}
			name = strings.ToLower(name)
			if keys[name] {
				return errors.New("duplicate JSON member")
			}
			keys[name] = true
		}
		if err := checkPresetKeys(d, depth+1); err != nil {
			return err
		}
	}
	if _, err := d.Token(); err != nil {
		return errors.New("invalid JSON")
	}
	return nil
}

func presetHeadersOK(p *profile.Profile) bool {
	if !httpguts.ValidHeaderFieldValue(p.Headers.UserAgent) || !httpguts.ValidHeaderFieldValue(p.Headers.UserAgentTemplate) {
		return false
	}
	for _, list := range [][]profile.HeaderPair{p.Headers.Order, p.Fetch.Order, p.WebSocket.Order, p.ClientHints.Order, p.ClientHints.FetchOrder} {
		for _, h := range list {
			if !presetHeaderOK(h.Key, h.Value) {
				return false
			}
			for _, v := range h.ValueByMethod {
				if !presetHeaderOK(h.Key, v) {
					return false
				}
			}
		}
	}
	for k, v := range p.ClientHints.Values {
		if !presetHeaderOK(k, v) {
			return false
		}
	}
	return true
}

func presetHeaderOK(k, v string) bool {
	if !httpguts.ValidHeaderFieldName(k) || !httpguts.ValidHeaderFieldValue(v) {
		return false
	}
	if v == "" {
		return true
	}
	key := strings.ToLower(k)
	switch key {
	case "user-agent", "accept", "accept-language", "accept-encoding", "accept-charset", "cache-control", "connection", "content-type", "pragma", "priority", "te", "upgrade", "upgrade-insecure-requests", "dnt", "sec-gpc", "sec-websocket-version", "sec-websocket-extensions", "device-memory", "dpr", "viewport-width", "rtt", "downlink", "ect", "save-data":
		return true
	}
	return strings.HasPrefix(key, "sec-ch-") || strings.HasPrefix(key, "sec-fetch-")
}
