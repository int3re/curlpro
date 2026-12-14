package quic

import "github.com/curlpro/curlpro/third_party/uquic/internal/protocol"

// [UQUIC] SetConnectionIDLimit sets the active connection ID limit the client
// advertised in its own transport parameters.
//
// [CURLPRO] uquic made this a no-op on its move to quic-go v0.59.1, reasoning
// that the advertised value already bounds what the server sends. It does —
// but the manager kept refusing past protocol.MaxActiveConnectionIDs (4), so
// a client advertising more (Safari: 64, Firefox: 8) closed the connection
// with CONNECTION_ID_LIMIT_ERROR as soon as a server honoured its limit. The
// manager holds what was advertised again; internal/client's
// TestEveryHTTP3ProfileCompletesARequest fails if a re-vendoring drops this.
func (h *connIDManager) SetConnectionIDLimit(limit uint64) { h.limit = limit }

// activeLimit is how many connection IDs the manager may hold: the advertised
// limit counts the one in use, the queue holds the rest.
func (h *connIDManager) activeLimit() uint64 {
	if h.limit < protocol.MaxActiveConnectionIDs {
		return protocol.MaxActiveConnectionIDs
	}
	return h.limit
}
