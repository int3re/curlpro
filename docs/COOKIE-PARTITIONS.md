# Cookie partitions (0.42)

Cookies now retain a complete `partition_key` in JSON. In Go it is a
`*curlpro.CookiePartitionKey`. The legacy `partition` site remains in exports.

```json
{"name":"example", "value":"test", "domain":"a.test", "path":"/",
 "secure":true, "same_site":"none",
 "partition_key":{"top_level_site":"https://a.test", "has_cross_site_ancestor":true}}
```

The site and ancestor bit are part of the cookie identity. The same name,
domain and path can coexist in same-site and cross-site partitions.
Chromium contexts inferred from Page/TopLevel and the request destination
include the cross-site bit. For a nested A → B → A frame chain, specify the
complete context explicitly because two URLs cannot describe every ancestor.
Firefox Total Cookie Protection retains its site-only partition behavior.
Legacy site-only imports infer the ancestor bit from the cookie domain.

Supply `CookiePartition` on Go Options or Request; Python and C ABI JSON use
`cookie_partition`. A request key overrides the session key; `{}` on the
request restores automatic selection. A top-level navigation ignores the
inherited session context. An explicit request key can model a nonced context.

```python
key = {"top_level_site": "https://a.test", "has_cross_site_ancestor": True}
s.cookies.set("example", "test", domain="a.test", secure=True,
              same_site="none", partition_key=key)
s.get("https://a.test/endpoint", cookie_partition=key)
```

Opaque contexts use `{"opaque_id":"application-context-123",
"has_cross_site_ancestor":true}` instead of a site. Each unrelated context
must have a different identifier. Opaque keys never match automatic site
selection. This ID belongs to the application; it does not reconstruct a
Chromium nonce. Chromium exports only an optional `partitionKeyOpaque` flag for a
non-serializable key (`false` can mean a hidden nonce), so that export alone cannot establish which records
share a browser partition. A consumer must retain them separately instead
of assigning every opaque cookie to one common partition.

Explicit contexts also isolate the HTTP cache and connection pool.
JSON exports, snapshots and cookie rollback retain the full key. Netscape
exports omit all partitioned cookies because that format cannot represent
their scope. Python 0.42 requires a native library of at least 0.42 so an
older library cannot silently ignore the new keys.

References: [CDP Network cookie fields](https://chromedevtools.github.io/devtools-protocol/tot/Network/#type-Cookie)
and [Chromium key serialization](https://github.com/chromium/chromium/blob/main/net/cookies/cookie_partition_key.cc).
