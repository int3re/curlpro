package client

import (
	"fmt"

	"github.com/curlpro/curlpro/third_party/fhttp/http2"

	"github.com/curlpro/curlpro/internal/fingerprint"
)

// H2Frame is one frame of an HTTP/2 connection's opening: what the client
// sends before and with its first request. The shape is the one cmd/hcapture
// records a browser's opening in (h2_opening), so the two compare as they
// are.
//
// The Akamai string keeps three things of the opening — the SETTINGS, the
// WINDOW_UPDATE and the PRIORITY frames — and drops where the request went
// and how its HEADERS frame was flagged and weighed. A Firefox profile that
// opened on stream 1 had the browser's Akamai string to the character while
// Firefox opens on 3, and an anti-bot turned the whole family away on it
// (issues-6, 2026-12-08). The frames whole are what a comparison needs.
type H2Frame struct {
	// Type is the frame's name: SETTINGS, WINDOW_UPDATE, PRIORITY, HEADERS.
	Type string `json:"type"`
	// Stream is the stream the frame is on; 0 is the connection.
	Stream uint32 `json:"stream"`
	// Flags are the frame's flags by name: END_STREAM, END_HEADERS, PRIORITY.
	Flags []string `json:"flags,omitempty"`
	// Settings are a SETTINGS frame's pairs, "id:value", in send order.
	Settings []string `json:"settings,omitempty"`
	// Increment is a WINDOW_UPDATE's.
	Increment uint32 `json:"increment,omitempty"`
	// Priority is a PRIORITY frame's block, or a HEADERS frame's when the
	// frame carries one.
	Priority *H2FramePriority `json:"priority,omitempty"`
}

// H2FramePriority is a priority block (RFC 7540 §6.3). Weight is as the RFC
// counts it, 1–256: one more than the byte on the wire.
type H2FramePriority struct {
	Weight    int    `json:"weight"`
	DependsOn uint32 `json:"depends_on"`
	Exclusive bool   `json:"exclusive"`
}

func framePriority(p http2.PriorityParam) *H2FramePriority {
	return &H2FramePriority{Weight: int(p.Weight) + 1, DependsOn: p.StreamDep, Exclusive: p.Exclusive}
}

// h2Opening is the frames a new HTTP/2 connection of this session opens
// with, the HEADERS frame of r — its first request — last. priorityHeader is
// the request's own priority header, which Chromium's weight follows;
// endStream says the request has no body.
//
// It is read off the transport the dial hands fhttp, by fhttp's rules, not
// off the profile: TestTheOpeningPreviewIsTheWire holds every profile's
// preview to the bytes a server received.
func (s *Session) h2Opening(r *Request, priorityHeader string, endStream bool) []H2Frame {
	tr := s.transport()

	settings := H2Frame{Type: "SETTINGS"}
	for _, id := range tr.SettingsOrder {
		settings.Settings = append(settings.Settings, fmt.Sprintf("%d:%d", uint16(id), tr.Settings[id]))
	}
	frames := []H2Frame{settings,
		{Type: "WINDOW_UPDATE", Increment: fingerprint.WindowUpdate(s.profile.HTTP2)}}

	// The first request's stream: 1, or where the profile says the browser
	// starts, or — the PRIORITY frames having taken theirs — after the last.
	stream := uint32(1)
	if tr.InitialStreamID != 0 {
		stream = tr.InitialStreamID
	}
	for _, p := range tr.Priorities {
		frames = append(frames, H2Frame{Type: "PRIORITY", Stream: p.StreamID, Priority: framePriority(p.PriorityParam)})
		stream = p.StreamID + 2
	}

	// The HEADERS frame's priority: the caller's own, else the profile's for
	// what the request is, else the transport's for every request, else
	// fhttp's (weight 256, exclusive). A zero block sets no PRIORITY flag.
	param := http2.PriorityParam{Exclusive: true, Weight: 255}
	if tr.HeaderPriority != nil {
		param = *tr.HeaderPriority
	}
	if own := r.H2Priority; own != nil {
		param = http2.PriorityParam{StreamDep: own.DependsOn, Exclusive: own.Exclusive, Weight: uint8(own.Weight - 1)}
	} else if p, ok := s.streamPriority(r, priorityHeader); ok {
		param = p
	}
	headers := H2Frame{Type: "HEADERS", Stream: stream}
	if endStream {
		headers.Flags = append(headers.Flags, "END_STREAM")
	}
	// A request's header block fits one frame; a block past the peer's
	// SETTINGS_MAX_FRAME_SIZE would continue in CONTINUATION frames.
	headers.Flags = append(headers.Flags, "END_HEADERS")
	if !param.IsZero() {
		headers.Flags = append(headers.Flags, "PRIORITY")
		headers.Priority = framePriority(param)
	}
	return append(frames, headers)
}
