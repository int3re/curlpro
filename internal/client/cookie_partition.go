package client

import (
	"net/url"
	"strings"

	"github.com/curlpro/curlpro/internal/profile"
)

// CookiePartitionKey identifies one cookie partition. OpaqueID is an
// application-assigned context identity, not a reconstruction of a browser's
// non-exportable nonce. Different opaque contexts must use different IDs.
// An empty key selects automatic partitioning on requests.
type CookiePartitionKey struct {
	TopLevelSite         string `json:"top_level_site,omitempty"`
	HasCrossSiteAncestor bool   `json:"has_cross_site_ancestor,omitempty"`
	OpaqueID             string `json:"opaque_id,omitempty"`
}

func (k *CookiePartitionKey) normalized() (*CookiePartitionKey, error) {
	if k == nil {
		return nil, nil
	}
	out := *k
	if out.OpaqueID != "" {
		if out.TopLevelSite != "" || len(out.OpaqueID) > 256 || strings.IndexFunc(out.OpaqueID, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return nil, configErr("opaque cookie partition needs a context ID of at most 256 characters and no top-level site")
		}
		return &out, nil
	}
	if out.TopLevelSite == "" {
		if out.HasCrossSiteAncestor {
			return nil, configErr("cookie partition ancestor flag requires a site or opaque context ID")
		}
		return &out, nil
	}
	var err error
	out.TopLevelSite, err = normalizePartition(out.TopLevelSite)
	return &out, err
}

// key is internal only; separating the type and the ancestor bit prevents
// site, opaque and ordinary jars from aliasing each other.
func (k *CookiePartitionKey) key() string {
	if k == nil {
		return ""
	}
	if k.OpaqueID != "" {
		if k.HasCrossSiteAncestor {
			return "\x01" + k.OpaqueID + "\x00true"
		}
		return "\x01" + k.OpaqueID + "\x00false"
	}
	if k.TopLevelSite == "" {
		return ""
	}
	if k.HasCrossSiteAncestor {
		return k.TopLevelSite + "\x00true"
	}
	return k.TopLevelSite
}

func cookiePartition(site string, key *CookiePartitionKey) (*CookiePartitionKey, error) {
	if key == nil && site != "" {
		key = &CookiePartitionKey{TopLevelSite: site}
	}
	out, err := key.normalized()
	if err != nil {
		return nil, err
	}
	if site != "" {
		normal, err := normalizePartition(site)
		if err != nil {
			return nil, err
		}
		if out == nil || normal != out.TopLevelSite || out.OpaqueID != "" {
			return nil, configErr("cookie partition and partition_key disagree")
		}
	}
	if out.key() == "" {
		return nil, nil
	}
	return out, nil
}

func (c Cookie) partitionIndex() string {
	if c.PartitionKey != nil {
		return c.PartitionKey.key()
	}
	return c.Partition
}

// cookiePartitionFor uses the whole known chain. Explicit keys are useful
// when an intermediate cross-site ancestor is absent from Page/TopLevel,
// or when a caller owns an opaque context. Navigation ignores inherited
// context, but an explicit request key can model a nonced navigation.
func (s *Session) cookiePartitionFor(r *Request, u, top *url.URL, nav bool) *CookiePartitionKey {
	k := s.explicitCookiePartition(r, nav)
	if k != nil && k.key() != "" {
		out, _ := k.normalized() // validated before the request
		return out
	}
	p := s.cookiePolicy()
	cross := p != nil && p.Partitioning != profile.PartitionThirdParty && s.thirdParty(p, r, u, top, nav)
	return &CookiePartitionKey{TopLevelSite: schemefulSite(top), HasCrossSiteAncestor: cross}
}

// explicitCookiePartition is also used to isolate connection and cache state
// when the caller provides a context independent of the visible page URLs.
func (s *Session) explicitCookiePartition(r *Request, nav bool) *CookiePartitionKey {
	k := s.opts.CookiePartition
	if nav {
		k = nil
	}
	if r != nil && r.CookiePartition != nil {
		k = r.CookiePartition
	}
	return k
}
