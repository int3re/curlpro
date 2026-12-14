package client

import (
	"strconv"
	"strings"

	"github.com/curlpro/curlpro/third_party/fhttp/http2"
)

// streamPriority is the priority a request's HTTP/2 HEADERS frame carries
// when the profile weighs requests by what they are, and false when it does
// not (the transport's stream_weight then goes on every request).
//
// Both browsers vary the weight per request, and the profiles used to send
// one for all: the Firefox profiles from 155 sent Chrome's 256 exclusive
// (fhttp's default, as no stand had recorded the block), the earlier ones
// 42 on a fetch where Firefox sends 22. Found after an anti-bot let a live
// Firefox through and turned every Firefox profile away (issues-5,
// 2026-12-07). Measured on the hcapture -subres page:
//
//   - Firefox: by the loader's priority — 42 a document or a preload, 22 a
//     fetch, a frame, a script or a stylesheet, 32 a font, 12 an image, 2 a
//     beacon — never exclusive, from the root (http2.stream_weights);
//   - Chrome: by the urgency it writes into the request's priority header —
//     256, 220, 183, 147, 110 for u=0 to u=4 — exclusive
//     (http2.stream_weight_urgency). Concurrent streams also depend on the
//     last open one of the same or a higher priority; that chain is not
//     reproduced, and a request on a connection with nothing else in flight
//     depends on the root, as the browser's does.
func (s *Session) streamPriority(r *Request, priorityHeader string) (http2.PriorityParam, bool) {
	h2 := s.profile.HTTP2
	weight := 0
	if w, ok := h2.StreamWeights[s.priorityKey(r)]; ok {
		weight = int(w)
	} else if len(h2.StreamWeightUrgency) == 8 && s.sendsPriority() {
		weight = int(h2.StreamWeightUrgency[urgency(priorityHeader)])
	}
	if weight < 1 || weight > 256 {
		return http2.PriorityParam{}, false
	}
	return http2.PriorityParam{
		Exclusive: h2.StreamExclusive != nil && *h2.StreamExclusive,
		Weight:    uint8(weight - 1), // on the wire, one less (RFC 7540)
	}, true
}

// priorityKey names what a request is in http2.stream_weights: its resource
// kind, else "fetch" or "navigate".
func (s *Session) priorityKey(r *Request) string {
	switch s.modeFor(r) {
	case ModeResource:
		return r.Resource
	case ModeFetch:
		return "fetch"
	}
	return "navigate"
}

// sendsPriority says whether the profile's navigation set carries the
// priority header: the urgency rule describes a browser that writes one,
// and a request of it without one is urgency 3 — while an older Chrome,
// which writes none, keeps its stream_weight.
func (s *Session) sendsPriority() bool {
	for _, h := range s.profile.Headers.Order {
		if strings.EqualFold(h.Key, "priority") {
			return h.Value != ""
		}
	}
	return false
}

// urgency reads u= out of an RFC 9218 priority header; 3 when it is absent.
func urgency(v string) int {
	for _, item := range strings.Split(v, ",") {
		item = strings.TrimSpace(item)
		if n, ok := strings.CutPrefix(item, "u="); ok {
			if u, err := strconv.Atoi(n); err == nil && u >= 0 && u <= 7 {
				return u
			}
		}
	}
	return 3
}
