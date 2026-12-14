# curlPro architecture

curlPro is an HTTP client with one Go core and runtime JSON profiles. A profile
can change independently of the executable while its fields and values are
supported by the installed core. [FormatVersion](internal/profile/format.go)
records the minimum native version for the current profile format.

## Public entry points

```text
Python (ctypes) | C/C++ | .NET | Java | Node.js | PHP | Rust
                         |
                  include/curlpro.h
                         |
                  lib/ (c-shared)
                         |
Go (curlpro.go) ------ internal/client ------ internal/profile
                         |                         |
                         |                  JSON files / signed bundles
                         |
              +----------+----------+
              |          |          |
            uTLS       fhttp    uQUIC + internal/h3
                                    |
                              internal/qpack
```

[Go callers](bindings/go/README.md) link the root package directly.
The [other bindings](bindings/README.md) use the [C ABI](docs/C-ABI.md).
A handle identifies a session, stream, socket or pending operation.
Control messages use JSON. A frame carries a little-endian 32-bit JSON length,
the metadata and the raw body. Callers release native result buffers with
`curlpro_free`.

## Request lifecycle

1. Python [session.py](python/curlpro/session.py) owns the session and hooks.
   [_request.py](python/curlpro/_request.py) validates options and prepares
   the request. [_response.py](python/curlpro/_response.py) decodes responses.
   [aio.py](python/curlpro/aio.py) uses the completion queue in
   [lib/async.go](lib/async.go) for asynchronous operations.
2. [lib/session_config.go](lib/session_config.go) and
   [lib/request_json.go](lib/request_json.go) map ABI data to core types.
   The Go API accepts those types directly.
3. [Session.Do](internal/client/client.go) reads a bounded body from
   [DoStream](internal/client/stream.go). Streaming callers close their own
   streams. Session state includes cookies, cache entries and the connection pool.
4. [send.go](internal/client/send.go) sends a single request.
   [dial.go](internal/client/dial.go) establishes connections and
   [transport.go](internal/client/transport.go) configures HTTP/2.
   [internal/h3](internal/h3/README.md) contains the HTTP/3 client.

## Profile loading

A file holds one profile at the top level. For example, a local alias can
inherit the fields of a registered profile.

```json
{
  "name": "local-test",
  "based_on": "chrome-151-windows"
}
```

The Python wheel contains profiles beside the package. From a checkout, load
`profiles/` explicitly. Go supports directories and `fs.FS`. Python can also
register profiles at runtime. [Signed bundles](internal/profile/bundle.go)
carry a format version and a minimum ABI version.

[Registry](internal/profile/profile.go) validates changes against a private
index under the write lock and publishes the index once. Failed validation
leaves the previous index intact. A child may arrive before its parent.
Resolution checks the complete chain and rejects missing parents and cycles.
The CLI checks both resolution and spec construction.

## What the profile covers

| Layer | Fields |
|---|---|
| TLS | ciphers, extensions + order, curves, sigalgs, ALPN, ALPS (17513/17613), cert_compression, key_share, permute_extensions, record_size_limit, trust_anchors |
| HTTP/2 | settings + **order**, connection_window_update, priority frames, pseudo_header_order, header_order, stream_weight/exclusive |
| HTTP/3 | qpack parameters, quic_transport_params + order, grease frames |
| Headers | the set, the order, the case, client hints |

## Maintenance and verification

- [third_party](third_party/README.md) contains the module-local protocol
  libraries. Ordinary dependencies are pinned by go.mod and go.sum and copied
  into vendor for offline builds. The source archive includes both trees.
- The [release workflow](.github/workflows/wheels.yml) unpacks the source
  archive, builds its shared library offline and loads the packaged profiles.
  The [test workflow](.github/workflows/test.yml) separately runs an external
  Go consumer.
- `go run ./cmd/curlpro list` builds the available profile specs offline.
  `go run ./cmd/curlpro validate -coverage-only` reports the fraction with
  references. CI requires a reference for every profile. Only `-update`
  writes reference files. [BrowserLeaks baselines](reference/baselines)
  record what the service observed from curlPro. Browser capture provenance
  remains a separate property of the profile.
- A successful offline build does not establish agreement with a browser.
  Profile provenance, local tests and historical comparisons measure different
  things. See [capture](docs/CAPTURE.md), [schema](docs/PROFILE-SCHEMA.md)
  and [the user guide](docs/GUIDE.md).

## Traps (found during the research; they cost other projects bugs)

- **PRIORITY weight = wire_value + 1** (RFC 7540). The commonest mistake in other
  implementations.
- **WINDOW_UPDATE serialises as `%02d`** — an absent one gives `00`, not `0`.
- **Chrome ≥110 shuffles its extensions.** Five consecutive captures give 5
  different JA3 values and 1 identical JA4. Build a profile only from the
  normalised form, from at least 5 samples.
- **`ShuffleChromeTLSExtensions` mutates the slice in place.** A cached spec is a
  frozen order on every connection, which is an anomaly in itself. Derive it
  afresh per connection.
- **A post-quantum key_share (~1216 bytes) splits the ClientHello across two TCP
  segments.** In tshark take `tcp.reassembled.data`, not `tcp.payload` — the
  latter truncates silently.
- **SNI affects JA4:** connecting by IP changes `d` to `i` and the extension
  count. Use `localhost` or host-resolver-rules, never a bare IP.
- **The services disagree about computing JA3/JA4.** browserleaks is the
  reference; scrapfly uses `supported_versions` instead of the legacy version in
  JA3 and sorts the sigalgs against the specification.

## Licences

- uTLS — BSD-3
- fhttp (bogdanfinn) — BSD-3
- httpcloak — MIT (if the profile schema is borrowed)
- **JA4** (TLS client) — BSD-3, no patent claims
- **JA4S/JA4H/JA4X/JA4T** — FoxIO License 1.1, patent-pending. Free for internal
  and academic use; commercial monetisation requires an OEM licence. This matters
  because the library computes JA4H — see `internal/fingerprint/ja4h.go`.

## The stages

All six points of the original plan are done. The first release, 0.2.0, was on
5 September 2026; the current one is named in [docs/RELEASE.md](docs/RELEASE.md).
The chronology is in [ROADMAP.md](ROADMAP.md); the complete, verified
description of what the library does is [docs/GUIDE.md](docs/GUIDE.md).
