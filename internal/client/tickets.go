package client

import (
	"sync"

	utls "github.com/curlpro/curlpro/third_party/utls"
)

// Shared ticket caches.
//
// A session keeps the TLS tickets servers issue it, so its second connection
// to a host resumes the way a browser's does (PSK, a shorter handshake). The
// cache belongs to the session on purpose: two identities sharing tickets
// could be linked by the very mechanism that makes each look like a
// returning browser. A caller that runs one identity over several sessions —
// a proxy opening a session per client connection, so that each one maps to
// one connection upstream — names a group instead (Options.TicketCache), and
// its sessions resume each other's: without that, no connection upstream
// ever resumed, while the browser behind the proxy does, and a missing PSK
// is a mark of its own.

// The cache is partitioned the way the family partitions its connections.
//
// A browser does not resume across those lines. Chromium's session cache is
// keyed by the server, the NetworkAnonymizationKey and the privacy mode
// (SSLClientSocketImpl::GetSessionCacheKey); Firefox's by a peer ID that is
// "anon:" for an anonymous connection, then host:port, then the origin
// attributes with their partition key (CommonSocketControl::GetPeerId).
// Measured on cmd/hcapture -origins -close, every connection closed after
// one response (Firefox 161.0.1, 2026-12-08): the first request without
// credentials to a host did a full handshake while tickets from credentialed
// connections to it lay ready, the next one resumed; the first credentialed
// request to another site under the page did a full handshake after a dozen
// anonymous ones to it had resumed each other, and after that site had been
// visited at the top level. Chrome 158 the same on the page without -close:
// its first connection without credentials and its first one to another
// site under the page were full handshakes, and a top-level visit to that
// site resumed. Until 0.41 one cache served all of it, and a request
// without credentials resumed with a ticket no browser would have offered.

// ticketPartition is the part of a ticket cache one kind of connection uses.
type ticketPartition struct {
	cache  utls.ClientSessionCache
	prefix string
}

func (p ticketPartition) Get(key string) (*utls.ClientSessionState, bool) {
	return p.cache.Get(p.prefix + key)
}

func (p ticketPartition) Put(key string, cs *utls.ClientSessionState) {
	p.cache.Put(p.prefix+key, cs)
}

// ticketsFor is the session's ticket cache as a connection under spec sees
// it: the whole cache for a family that partitions nothing, else the part
// for the connection's top-level site and credentials kind.
func (s *Session) ticketsFor(spec dialSpec) utls.ClientSessionCache {
	if s.tlsSessions == nil || (!spec.anon && spec.site == "") {
		return s.tlsSessions
	}
	prefix := spec.site + "\x00"
	if spec.anon {
		prefix = "anon:" + prefix
	}
	return ticketPartition{cache: s.tlsSessions, prefix: prefix}
}

// ticketGroupHosts bounds a group: the hosts of one identity, generously.
const ticketGroupHosts = 256

var (
	ticketGroupsMu sync.Mutex
	ticketGroups   = map[string]utls.ClientSessionCache{}
)

// sharedTickets returns the named group's cache, making it on first use.
func sharedTickets(name string) utls.ClientSessionCache {
	ticketGroupsMu.Lock()
	defer ticketGroupsMu.Unlock()
	c, ok := ticketGroups[name]
	if !ok {
		c = utls.NewLRUClientSessionCache(ticketGroupHosts)
		ticketGroups[name] = c
	}
	return c
}

// DropTicketCache forgets a named group: the sessions that use it keep the
// cache they hold, new ones start an empty one. Reports whether it existed.
func DropTicketCache(name string) bool {
	ticketGroupsMu.Lock()
	defer ticketGroupsMu.Unlock()
	_, ok := ticketGroups[name]
	delete(ticketGroups, name)
	return ok
}

// TicketCaches counts the named groups (for leak checks).
func TicketCaches() int {
	ticketGroupsMu.Lock()
	defer ticketGroupsMu.Unlock()
	return len(ticketGroups)
}
