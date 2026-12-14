package client

import (
	"github.com/curlpro/curlpro/internal/profile"
	"github.com/curlpro/curlpro/third_party/fhttp/http2"
	"github.com/curlpro/curlpro/third_party/fhttp/http2/hpack"
)

// hpackMode is one entry of the profile's HPACK policy: a mode, or never
// indexed below a value length (below > 0) and the default above it.
type hpackMode struct {
	mode  hpack.IndexMode
	below int
}

// hpackPolicy is the profile's HPACK representation by field name and
// value, nil when it names none (the encoder indexes whatever fits).
func hpackPolicy(h2 profile.HTTP2Spec) func(name, value string) hpack.IndexMode {
	pol := h2.HPACKIndexingPolicy
	if len(pol) == 0 {
		return nil
	}
	modes := make(map[string]hpackMode, len(pol))
	def := hpack.IndexDefault
	for name, m := range pol {
		var hm hpackMode
		if n, ok := profile.HPACKNeverBelow(m); ok {
			hm.below = n
		} else {
			hm.mode = map[string]hpack.IndexMode{"incremental": hpack.IndexIncremental,
				"without": hpack.IndexWithout, "literal": hpack.IndexLiteral, "never": hpack.IndexNever}[m]
		}
		if name == "default" {
			def = hm.mode
		} else {
			modes[name] = hm
		}
	}
	return func(name, value string) hpack.IndexMode {
		m, ok := modes[name]
		switch {
		case !ok:
			return def
		case m.below > 0 && len(value) < m.below:
			return hpack.IndexNever
		case m.below > 0:
			return def
		}
		return m.mode
	}
}

// hpackNameRef is the profile's choice of a literal's name entry.
func hpackNameRef(h2 profile.HTTP2Spec) hpack.NameRef {
	switch h2.HPACKNameIndex {
	case "first":
		return hpack.NameFirstStatic
	case "scan":
		return hpack.NameScan
	}
	return hpack.NameGo
}

// transport builds the HTTP/2 transport from the profile.
func (s *Session) transport() *http2.Transport {
	h2 := s.profile.HTTP2

	settings := make(map[http2.SettingID]uint32, len(h2.Settings))
	order := make([]http2.SettingID, 0, len(h2.Settings))
	for _, st := range h2.Settings {
		id := http2.SettingID(st.ID)
		settings[id] = st.Value
		order = append(order, id)
	}

	// TLSClientConfig is not set: the handshake is done by uTLS, and
	// NewClientConn receives an already established connection.
	tr := &http2.Transport{
		Settings:          settings,
		SettingsOrder:     order,
		ConnectionFlow:    h2.ConnectionWindowUpdate,
		PseudoHeaderOrder: h2.PseudoOrder,
		// The body is decoded by conn.roundTrip, as on HTTP/1.1: fhttp's own
		// decoder took zstd with a 512 MB window allocated up front, and knew
		// no stacked encodings.
		DisableCompression: true,
		// Expect: 100-continue holds the body (patch edit l).
		ExpectContinueTimeout: s.expectContinue(),
	}
	// Priority on the HEADERS frame.
	//
	// A value of 0 means "do not send": that is how Safari behaves. A zero
	// PriorityParam does not set the PRIORITY flag, whereas nil would make
	// fhttp substitute its own default (weight 255, exclusive) — which happens
	// to be right for Chrome and wrong for everyone else.
	if h2.StreamWeight != nil {
		if *h2.StreamWeight == 0 {
			tr.HeaderPriority = &http2.PriorityParam{}
		} else {
			excl := h2.StreamExclusive != nil && *h2.StreamExclusive
			// On the wire the weight is one less than declared (RFC 7540).
			tr.HeaderPriority = &http2.PriorityParam{
				StreamDep: 0,
				Exclusive: excl,
				Weight:    uint8(*h2.StreamWeight - 1),
			}
		}
	}
	// The header block field by field as the profile's browser writes it, and
	// its bodies' frames no larger than the browser's (patch edits m, n, o).
	tr.HPACKIndexPolicy = hpackPolicy(h2)
	tr.HPACKNameRef = hpackNameRef(h2)
	tr.HPACKHuffmanAlways = h2.HPACKHuffman == "always"
	tr.DisableCookieSplit = h2.DisableCookieSplit != nil && *h2.DisableCookieSplit
	tr.DataFrameMaxSize = h2.DataFrameMaxSize
	// The stream the connection's first request takes, where the browser
	// does not count from 1 (Gecko and okhttp start on 3). With PRIORITY
	// frames fhttp moves it past the last of them whatever this says.
	tr.InitialStreamID = h2.FirstStreamID
	// fhttp writes them after the WINDOW_UPDATE and moves the first request's
	// stream past the last of them.
	for _, f := range h2.PriorityFrames {
		tr.Priorities = append(tr.Priorities, http2.Priority{
			StreamID: f.StreamID,
			PriorityParam: http2.PriorityParam{
				StreamDep: f.DependsOn,
				Exclusive: f.Exclusive,
				Weight:    uint8(f.Weight - 1),
			},
		})
	}
	return tr
}
