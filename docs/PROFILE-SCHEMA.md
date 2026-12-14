# The profile schema

A profile is a JSON file. The engine interprets it; nothing needs compiling until
a browser brings a genuinely new primitive.

The schema borrows the `based_on` delta model from `sardanioss/httpcloak` (MIT),
where it had proven itself: a monthly Chrome bump that changes only the UA and
the sigalgs is a file of ~40 lines.

## Resolution and inheritance

```
LookupCustom(name)                    // the runtime registry, registered from Python
  ↓ not there
the loaded directory                  // profiles/ inside the wheel, or one of your own
  ↓ not there
based_on → recursively upwards        // the chain of deltas
  ↓ the bottom
a Go literal                          // a full preset with real bytes
```

Cycle protection in `based_on` is mandatory — the chain can be long
(chrome-152 → 151 → 150 → … → 146).

> The original design put the profiles into the binary through `//go:embed`, and
> older notes still say so. It was not done that way: the profiles ship as data
> inside the wheel and are read from disk. There is not one `go:embed` in the
> repository.

## An example delta

```jsonc
{
  "version": 1,
  "preset": {
    "name": "chrome-152-windows",
    "based_on": "chrome-151-windows",
    "tls": {
      "signature_algorithms": [2308, 2309, 2310, 1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537],
      "trust_anchors": ["82df130201", "82df130206", "..."]
    },
    "headers": {
      "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "values": { "sec-ch-ua": "\"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"" },
      "order": [
        { "key": "sec-ch-ua", "value": "\"Chromium\";v=\"152\", ..." },
        { "key": "sec-ch-ua-mobile", "value": "?0" },
        { "key": "sec-ch-ua-platform", "value": "\"Windows\"" },
        { "key": "upgrade-insecure-requests", "value": "1" },
        { "key": "user-agent", "value": "" },
        { "key": "accept", "value": "text/html,..." },
        { "key": "sec-fetch-site", "value": "none" },
        { "key": "accept-encoding", "value": "gzip, deflate, br, zstd" },
        { "key": "cookie", "value": "" },
        { "key": "priority", "value": "u=0, i" }
      ],
      "custom_anchor": "accept-encoding"
    }
  }
}
```

`2308/2309/2310` = `0x0904/0x0905/0x0906` = ML-DSA-44/65/87.

### An empty value is a slot

`"value": ""` means "a position with no value". A slot holds a place for a header
that will arrive later: from the session, from the request, or from the transport
itself. A slot with nothing behind it does not reach the request. A few names are
filled by the library:

- `user-agent` — from `headers.user_agent`;
- `cookie` — from the session jar, and if the jar is empty the header is not sent;
- `origin` — the page's origin when the session names a page (on every
  cross-origin fetch and on anything with a body), else the request's own
  origin on any method except GET and HEAD (a browser sends `Origin` on
  anything with a body, including a navigational form POST);
- `referer` — derived from the page the session names, under
  `strict-origin-when-cross-origin`; without a page the slot drops out. Every
  Chromium profile carries it after `sec-fetch-dest`, every Firefox profile
  after `origin` — where Chrome 153 and Firefox 156 put it (measured
  2026-09-19 on `cmd/hcapture -origins`);
- `content-length` — added by the transport after the assembly; the slot only
  fixes the position;
- `if-none-match`, `if-modified-since` — the validators of a stored response
  when the session's cache revalidates it, and `cache-control` — `max-age=0`
  on a reload (`cache="no-cache"`), in the profiles of the browsers that send
  it (Chromium). Where Chrome 154 and Firefox 156 put them (`cmd/hcapture
  -cache`, [STAGE22](STAGE22-RESULTS.md)) is written into the orders by
  `scripts/gen-resources.py` and `scripts/gen-identities.py`; a profile
  without the slots gets the validators at the end;
- `content-type` and any other name — the value from the session or request
  headers; without one the slot drops out.

The slot is needed because otherwise the header would be appended at the end:
Chrome sends `cookie` between `accept-language` and `priority`, and
`Content-Length` third, right after `Connection` (measured against Chromium 148,
STAGE14). The Chrome and Edge profiles carry `content-length`, `content-type` and
`origin` slots; the positions for Firefox and Safari are not measured.

### `custom_anchor`

The name of the header **before** which user-supplied headers are placed (through
the session or a request argument). An empty value means "at the end".

Measured against Chromium 148 and Chrome 152: custom fetch/XHR headers land in
the renderer's cluster together with `sec-ch-ua*`, `User-Agent` and
`Content-Type`. The order inside that cluster is decided by Blink's hash table
and cannot be reproduced exactly. The navigational set uses the anchor `accept`
as the closest approximation; the real cluster lives in the `fetch` section.

The anchor is a **comma-separated list**: the first name present in the set is
taken. That is how Firefox puts custom headers before `Connection` over HTTP/1.1
and before `Upgrade-Insecure-Requests` in HTTP/2, where there is no `Connection`.

The order list is read as **what is wanted**, not as a list of what exists. A name
with no header behind it is simply skipped.

### `websocket`

The WebSocket handshake is a set of its own: Chrome sends neither `sec-ch-ua` nor
`sec-fetch-*` nor `accept` on it, but does send `Pragma` and `Cache-Control`, and
puts `Sec-WebSocket-Key` after `Accept-Language`. The `websocket.order` section is
a list of pairs in send order and send case; an empty value is a slot: `host`,
`user-agent`, `origin`, `sec-websocket-key`, `sec-websocket-protocol` (which drops
out without subprotocols), `cookie`; any other empty name takes its value from
`headers.order` (`accept-encoding`, `accept-language`). The Chrome/Edge template
is measured (STAGE14), Firefox/Tor come from known captures, and Safari has no
section and gets the RFC minimum from the code.

### `fetch`

The second header set — for `fetch()` and `XMLHttpRequest` requests. The
navigational one does not suit them: the browser sends `accept: */*`,
`sec-fetch-mode: cors`, `sec-fetch-dest: empty`, `Origin` and `Referer`, while
sending no `upgrade-insecure-requests` and no `sec-fetch-user` at all. In a
browser a custom header occurs **only** on such requests, which is why a request
carrying one on top of the navigational set is anomalous whatever the anchor.

| Field | Purpose |
|---|---|
| `order` | pairs in send order; an empty value is a slot |
| `http1_order` | the order and case for HTTP/1.1, including `Host` and `Connection` |
| `custom_anchor` | the anchor for custom headers, a comma-separated list |

A slot whose name is known to the navigational set (`sec-ch-ua*`,
`accept-encoding`, `accept-language`, `user-agent`) takes its value from there: a
delta for a new Chrome version fixes `sec-ch-ua` once. The rest
(`content-type`, `content-length`, `origin`, `referer`, `cookie`) are filled by
the request, the library or the transport.

The mode is chosen automatically: fetch, if the method is not GET, HEAD or POST,
if the body does not look like a form, if a header is set that the navigational
set does not know, or if `sec-fetch-mode` / `sec-fetch-dest` carry a value no
navigation has (`cors`, `empty`). Explicitly — `mode="navigate"` or
`mode="fetch"`. A profile with no `fetch` section is navigational in auto mode;
an explicit `mode="fetch"` on it is refused with the reason, because the
navigational set under a fetch name — `sec-fetch-user: ?1` beside the caller's
`sec-fetch-mode: cors` — is a request no browser makes. Every Chromium and
Firefox profile carries the section; a delta inherits it, and a full capture
takes it, with `http1` and `websocket`, from the newest profile of its family
(`curlpro capture -sets`).

### `resources`

The requests a page makes for its resources — stylesheets, scripts, images,
fonts, frames, prefetches, beacons — each kind with its own `Accept`,
`sec-fetch-dest`, `sec-fetch-mode`, `priority` and order (since 0.13, ABI
0.24: a file carrying the section does not load into an older library).
Written by `scripts/gen-resources.py` from `cmd/hcapture -subres` captures,
not by hand; present on `chrome-153-windows` and `firefox-156-windows` and
inherited down their chains.

| Field | Purpose |
|---|---|
| `orders` | header orders by name — `no-cors`, `cors`, `navigate` (a frame's document) — as lists of names, no values |
| `http1_orders` | the same over HTTP/1.1, in the browser's case, `Host` and `Connection` included; a kind may have one of its own |
| `kinds` | by name: `dest`, `mode` (`no-cors` by default, `cors` for what is always CORS, `navigate` for a frame), `accept` (empty: the navigation set's), `accept_encoding` (only where it differs), `priority` (empty: none sent), `revalidate_priority` (the priority of the kind's conditional request where it differs: Firefox 156 revalidated an image with `u=5`, first asked with `u=5, i`; since 0.14), `purpose` (`sec-purpose`), `order` and `http1_order` (only where the kind needs its own) |
| `storage_access` | the value of `sec-fetch-storage-access` on a cross-site credentialed request: `active` for Chrome 153, `none` for Firefox 156 |
| `cors_origin` | `always` (Chrome: `Origin` on every CORS resource) or `cross-origin` (Firefox) |

Every value of a request comes from the kind, from the navigation set by name
(`user-agent`, `sec-ch-ua*`, `accept-encoding`, `accept-language`,
`upgrade-insecure-requests`, `te`), or from the request itself (`cookie`,
`origin`, `referer`, `sec-fetch-site`, `sec-fetch-storage-access`,
`content-type`, `content-length`); a name with nothing for it is not sent. A
delta replaces the orders and kinds it names and inherits the rest, so a new
browser version edits the one kind that moved. The fetch and navigation
orders may carry `sec-fetch-storage-access` as a slot; it is filled only on a
cross-site request with credentials, never on a top-level navigation.

### What is mandatory

`tls.permute_extensions` is set explicitly — on the profile itself or on an
ancestor. There is no default: shuffling is right for Chrome ≥ 110 and wrong for
everyone else, and a profile without the field used to be shuffled silently.
`Resolve` rejects a profile without it, as it does a `stream_weight` outside
0..256 and an `http3.settings_order` that does not cover `settings`.

`tls.allow_blunt_mimicry` permits reproducing an extension uTLS does not know,
as raw bytes from `raw_client_hello`. Without it a new codepoint
(`trust_anchors` 0xCA34 in Chrome 152) breaks the parsing of a capture with
"unsupported extension", and the profile would need Go changes. The risk is
bounded: uTLS knows and generates the key material (`key_share`, ECH) itself, and
only static extensions go out raw. `curlpro capture` turns the field on by itself
when the spec will not build without it, and says so.

Boolean fields that a delta may **turn off** are pointers:
`send_grease_frame`, `priority_param`, `send_initial_rtt`,
`legacy_version_information_id`. With a bare bool, "false" was indistinguishable
from "not set".

## The fields

⚠ The tables below describe the **intended schema** rather than the current
parsing. The loader enables `DisallowUnknownFields`, so a field absent from the
Go structures in `internal/profile` is rejected. Implemented today: `tls` —
`raw_client_hello`, `client_hello_spec`, `cipher_suites`, `compression_methods`,
`extensions`, `signature_algorithms`, `alpn`, `permute_extensions`,
`resume_omits_session_ticket`, `retry_omits_cert_compression`; `http1` —
`order`, `connection`; `http2` — `settings`, `connection_window_update`,
`pseudo_order`, `stream_weight`, `stream_exclusive`, `stream_weights`,
`stream_weight_urgency`, `priority_frames`, `first_stream_id`, `hpack_indexing_policy`, `hpack_name_index`, `hpack_huffman`, `disable_cookie_split`, `data_frame_max_size`; `http3` — `settings`,
`settings_order`, `pseudo_order`, `send_grease_frame`, `priority_param`; `quic` —
`parrot`, `connection_options`, `send_initial_rtt`,
`legacy_version_information_id`, `grease_version_first`; `headers` —
`user_agent`, `order`, `form_boundary`, `custom_anchor`; `websocket` — `order`;
and the top-level `source`. The rest is plan.

### `source`

Provenance of a profile, or a part of one, this project did not capture.
Absent on a captured profile; inherited along the `based_on` chain, so a
delta on a transcribed profile is transcribed too — unless the mark covers
parts only and the delta brings its own of every one of them. Reported by `capabilities()` (`measured: false`,
`source`), by the fingerprint and by the audit (`transcribed_profile`).

| Field | Purpose |
|---|---|
| `kind` | `transcribed` — another project's description, copied; `derived` — built here from published facts (a release note naming the Chromium, a real User-Agent) on a captured twin, by `scripts/derive-current.py` |
| `covers` | the parts the mark concerns when not the whole profile: `http2.settings` (the SETTINGS frame and the connection WINDOW_UPDATE), on the fourteen corpus profiles whose signature recorded none |
| `from` | the project, e.g. `github.com/0x676e67/wreq-util` |
| `ref`, `path` | the commit the data was read at, and the file inside it |
| `date` | when it was transcribed, `YYYY-MM-DD` |
| `note` | what exactly was taken — which captured profile supplies the hello and HTTP/2, what the source claimed, and where that claim contradicts a measurement |

`scripts/transcribe-wreq.py` writes these; a transcribed profile is always a
delta on a captured one and carries only `headers` (and, for four Safari
versions, one `http2` setting) besides the mark. `scripts/transcribe-tlsclient.py`
writes those from `bogdanfinn/tls-client`: deltas on a captured one too, but
carrying a `tls` of their own in field form (below) and their `http2`, since
those hellos have no captured twin — except `brave-1.88-windows`, whose hello
is Chrome 146's and which carries headers and orders only.

### `tls`
| Field | Purpose |
|---|---|
| `client_hello` | the name of a uTLS preset (`HelloChrome_133`) — the quick path |
| `client_hello_spec` | uTLS's native JSON `ClientHelloSpec` — the exact path |
| `raw_client_hello` | the raw record in base64 — the byte-exact path |
| `psk_client_hello`, `raw_psk_client_hello` | the same for a resumed connection |
| `quic_client_hello`, `quic_psk_client_hello` | separate specs for QUIC |
| `allow_blunt_mimicry` | reproduce unknown extensions verbatim (carefully — stale key_shares) |
| `resume_omits_session_ticket` | the resuming ClientHello has no `session_ticket` extension. Firefox (NSS offers the TLS 1.2 ticket slot only when it holds no TLS 1.3 ticket — measured on Firefox 156); Chromium keeps it. A pointer, so a delta can turn it off |
| `retry_omits_cert_compression` | the hello of a retry has no `compress_certificate` extension (27): a request Firefox sends again, after the connection it went out on died under it, is on a socket flagged IS_RETRY, and `nsNSSIOLayer` sets the compression algorithms only without the flag (133 to 159 alike). Applied on the resend after a reused connection died; every other hello is the profile's. Measured on Firefox 159.0.1 with `hcapture -close` (0.41); Chromium sets its algorithms once for every connection. The retry is also a full handshake: Firefox evicts the peer's tickets before it, which the family does, not this field. A pointer, so a delta can turn it off |
| `signature_algorithms` | the sigalgs for TCP |
| `quic_signature_algorithms` | **separately**: Chrome 150 sends ML-DSA over TCP but not over QUIC |
| `delegated_credential_algorithms` | ext 34 (Firefox) |
| `alpn`, `alps` | the protocol lists; for ALPS, which codepoint — 17513 or 17613 |
| `cert_compression` | `brotli` / `zlib` / `zstd` |
| `key_share_curves` | the groups and how many of them |
| `trust_anchors` | ext 0xCA34, new in Chrome 152 |
| `permute_extensions` | whether to shuffle (Chrome 110+) |
| `record_size_limit` | ext 28 (Firefox) |
| `ja3`, `psk_ja3`, `ja3_extras` | the JA3 path — **for compatibility only**, and lossy (see FINGERPRINT-SPEC.md) |

#### Numeric identifiers in `tls.client_hello_spec`

Provide all three arrays shown below. The decoder accepts names and unsigned
JSON integers in the same list and preserves their order and duplicates.
For example, the following fragment illustrates the field syntax.

```json
{
  "cipher_suites": [4865, "TLS_AES_256_GCM_SHA384"],
  "compression_methods": [0],
  "extensions": [
    {"name": "supported_groups", "named_group_list": [4588, "x25519"]},
    {"name": "supported_versions", "versions": ["TLS 1.3", 771]},
    {"name": "signature_algorithms", "supported_signature_algorithms": [2308, 1027]},
    {"name": "key_share", "client_shares": [{"group": 4588}, {"group": 29}]},
    {"name": "compress_certificate", "algorithms": [2, "zlib"]}
  ]
}
```

`compression_methods`, `ec_point_format_list` and `ke_modes` use 8-bit values
(0–255). Cipher suites, groups, versions, signature schemes and certificate
compression algorithms use 16-bit values (0–65535). Numeric identifiers can
represent entries missing from the name dictionary. Strings are looked up
by name, so write `4865` without quotes. SSL 3.0 remains disabled in
`supported_versions`. Extension names and protocol strings stay textual.

### `http1`

| Field | Purpose |
|---|---|
| `order` | the header names in send order **and send case**; may name headers a request will not carry (`Content-Length`) |
| `connection` | the `Connection` value; empty means the header is not sent |

It differs from `http2` more than it looks. In HTTP/2 the names must be
lowercase; in HTTP/1.1 the case is arbitrary — and browsers use that:

```
Chrome:  Host, Connection, sec-ch-ua, …, Upgrade-Insecure-Requests,
         User-Agent, Accept, Sec-Fetch-*, Accept-Encoding, priority
Firefox: Host, User-Agent, Accept, …, Priority, TE
```

Chrome sends Title-Case for most names but leaves `sec-ch-*` and `priority`
lowercase. And `Host` and `Connection` appear, which do not exist in HTTP/2 at
all.

### `http2`
| Field | Purpose |
|---|---|
| `akamai` | the shortcut string `SETTINGS\|WU\|PRIORITY\|PSEUDO` — sets everything at once |
| `settings`, `settings_order` | the id/value pairs and **the send order** |
| `connection_window_update` | the WINDOW_UPDATE increment (Chrome: 15663105) |
| `priority_frames` | standalone PRIORITY frames after the preface, in order: `[{stream_id, weight, exclusive, depends_on}]`, the weight as declared (1–256). The streams are odd and rising; the first request takes the stream after the last (Firefox before 2024: 3–13, then 15). The Akamai string lists them as `stream:exclusive:depends_on:weight` |
| `first_stream_id` | the stream the client's count starts on — a connection's first request goes on it, the next on every second one after. Absent, 1: Chromium (`net/spdy`: `kFirstStreamId`) and Safari. **3 for Gecko and okhttp**: Firefox's `Http2Session` leaves stream 1 to an HTTP/1.1 Upgrade it never makes (`mNextStreamID(3)`), okhttp's `Http2Connection` does the same. PRIORITY frames take their streams off the same count and the first request then follows the last of them, so with `priority_frames` this may not name a stream past that one. No fingerprint string carries the number; measured on Firefox 159.0.1 and 161.0.1 and Chrome 158, okhttp's read from its source (0.41) |
| `header_priority` | PRIORITY on the HEADERS frame: `{stream_dep, exclusive, weight}` |
| `stream_weight`, `stream_exclusive` | the priority on the HEADERS frame. ⚠ on the wire the weight is one less (RFC 7540): Chrome 256, Firefox 42. **Zero means "do not send"**: that is how Safari behaves. An absent field hands the decision to the library, and its default (255, exclusive) is right only for Chrome |
| `stream_weights` | the HEADERS weight (1–256) by what the request is: `"navigate"`, `"fetch"`, or a kind of the `resources` section; a request whose key is absent takes `stream_weight`. Firefox weighs by its loader's priority (`Http2StreamBase::SetPriority`, 22 minus it): 42 a document or a preload, 22 a fetch, a frame, a script or a stylesheet, 32 a font, 12 an image, 23 a CSS image, 2 a beacon or a prefetch — measured on Firefox 161 (0.40) and 159.0.1 (0.41) |
| `stream_weight_urgency` | eight weights, the HEADERS weight by the urgency of the request's own `priority` header (RFC 9218, u=0 first; no `u` is 3), on a profile whose navigation set carries `priority`: Chromium derives both from one RequestPriority — `[256, 220, 183, 147, 110, 74, 37, 1]`, measured on Chrome 158 (0.40). Concurrent streams in Chrome also depend on the newest open one of the same or a higher priority; that chain is not reproduced |
| `no_rfc7540_priorities` | Safari 26 |
| `pseudo_order` | `[":method", ":authority", ":scheme", ":path"]` |
| `header_order` | the order of the ordinary headers |
| `hpack_indexing_policy` | each field's HPACK representation by its lowercase name, `"default"` naming the rest: `"incremental"` (into the dynamic table), `"without"` (a literal without indexing — an exact match in a table still goes indexed), `"literal"` (a literal even over an exact match), `"never"` (never indexed), `"never<N"` (never indexed when the value is shorter than N bytes, the default otherwise). Absent, whatever fits is indexed (Go's encoder). A proxy reads it off the client's own HEADERS frames. Measured (`capture/hpack/`): Chrome 156 indexes every field but the pseudo-headers other than `:authority` (`:path /` still goes indexed); Firefox 159 keeps `:path` a literal, `/` included, and never indexes a cookie crumb under 20 bytes |
| `hpack_name_index` | which entry a literal refers to for its name when more than one has it: `"last"` — the static table's last (`:path` 5), else the dynamic table's newest, Go's encoder (the default); `"first"` — the static table's first (`:method` 2, `:path` 4, `:scheme` 6), Chrome; `"scan"` — the dynamic table's oldest entry with the name before any static one, else the static table's last: Firefox scans the static table and then the dynamic one and keeps the last match |
| `hpack_huffman` | `"shorter"` — a string goes Huffman-coded only when that is shorter (the default; Chrome, Go); `"always"` — every string, `1`, `?1` and `v1` too (Firefox) |

The 26 Chromium-family profiles that bring their own HTTP/2 settings carry
Chrome's three fields, and the four Gecko ones (Firefox 133, 135, 155, Tor
Browser 14) Firefox's; their descendants inherit them. With Go's encoder the
recorded blocks came out different in 114 fields of Chrome's 203 and 89 of
Firefox's 114; now `TestTheHeaderBlocksMatchTheBrowsers` holds both to the
record. Not reproduced: Firefox writes a field larger than half the table as
a literal without indexing, where Go's rule indexes anything that fits.

The HEADERS priority per request: the four Gecko roots carry
`stream_weights` (Firefox 155 also its navigation's 42, not exclusive, which
it had lacked), and the six Chromium roots of the profiles that write a
`priority` header — Chrome 123, 124, 131, 133 and 150 for macOS, 151 for
Windows — `stream_weight_urgency`. A Chrome that writes no `priority` keeps its
one `stream_weight` on everything.

| `disable_cookie_split` | `true` sends Cookie as one field; by default it goes as crumbs, one field per pair, as browsers send it. A request's `headers_raw` sends its Cookie fields as given either way |
| `data_frame_max_size` | the largest DATA frame of a request body (below the server's `SETTINGS_MAX_FRAME_SIZE`) |
| `hpack_header_order`, `preface_ping_idle_ms`, `idle_ping_ms` | planned |
| `priority_table` | priority by `sec-fetch-dest` → `{urgency, incremental, emit_header}` |

### `http3`
`qpack_max_table_capacity`, `qpack_blocked_streams`, `max_field_section_size`,
`enable_datagrams`, `quic_initial_packet_size`, `quic_transport_param_order`,
`quic_connection_id_length`, `quic_connection_options`, `send_grease_frames`,
`quic_allow_0rtt`, `quic_chrome_style_initial`.

### `headers`
`user_agent`, `values` (a map), `order` (an ordered list of pairs).

The order **and the case** are part of the fingerprint. Chrome sends `sec-ch-ua`
lowercase and `Upgrade-Insecure-Requests` in Title-Case; in HTTP/2 everything is
lowercased, but the order is kept.

### `client_hints`
`full_version_list`, `platform_version`, `arch`, `bitness`, `model`, `wow64`.
Empty fields are derived from `sec-ch-ua` — otherwise a mismatch between the UA
and the client hints is easy to produce, and that mismatch is a signal in itself.

### `tcp` (optional, needs privileges)
`ttl` (128 on Windows / 64 on Linux), `mss`, `window_size`, `window_scale`,
`df_bit`. Out of reach of an ordinary user-space process; the field is reserved.

## Devices and high-entropy hints

From version 110 Chrome cut the model and the system version out of the
`User-Agent`: a capture of a Pixel 7 on Android 17 gives
`Mozilla/5.0 (Linux; Android 10; K) …` — the same placeholder on every phone. The
real device is reported through the hints, and the browser sends them **only
after the site has asked** with an `Accept-CH` header in a response. (The
`chrome-152-android` profile nevertheless carries a `user_agent_template`, by
the owner's decision: with a device chosen the model and Android version are
written into the string as Yandex writes them; without one the captured,
reduced string goes out.)

```
sec-ch-ua-model: "Pixel 7"
sec-ch-ua-platform-version: "17.0.0"
sec-ch-ua-arch: ""            ← empty on Android
sec-ch-ua-bitness: ""
sec-ch-ua-form-factors: "Mobile"
```

The profile describes this in two sections:

```json
"devices": [
  { "name": "Pixel 7", "model": "Pixel 7", "platform_version": "17.0.0" }
],
```

The Android profiles carry a pool of 46 real phones, not one. The model is the
exact `ro.product.model` — the string `sec-ch-ua-model` reports and Yandex
writes into the User-Agent — taken from Google's public Play device catalogue,
weighted to the Russian market. `scripts/gen-devices.py` owns the pool from a
committed seed (`scripts/android-devices.json`) and writes it into
`chrome-152-android` and `yandex-26.8-android` (the latter with `arch`);
`python/tests/test_devices.py` fails if a profile drifts from the seed. To grow
the pool, edit the seed and re-run the generator.

`device_kind` names what a pool holds: `phone`, `desktop`, `iphone` or
`distro`. A pool without one is phones, the only kind before 0.11; a delta
that brings its own `devices` brings its own kind with them (none means
phones), and a misspelt kind is refused at load. The generators write it.

The desktop and iOS pools, since 0.11, hold identities rather than phones.
`scripts/gen-identities.py` writes them from `scripts/identities.json` into
the Chromium desktops of 151–153, the iOS Safari profiles and the Firefox
Linux profiles (`--check` in CI catches drift). A Windows identity carries the
hint values, an iOS one the two version tokens of the string, a Linux Firefox
one the distribution token:

```json
{ "name": "Windows 11 24H2, Chrome 153.0.8010.52", "platform_version": "19.0.0",
  "full_version": "153.0.8010.52", "hint_arch": "x86", "bitness": "64",
  "wow64": "?0", "form_factors": "Desktop" },
{ "name": "iPhone, iOS 26.0.1", "os_version": "18_7", "version": "26.0.1" },
{ "name": "Linux, Ubuntu build", "distro": "Ubuntu; " }
```

`full_version` goes into `sec-ch-ua-full-version` and into `-full-version-list`,
which is the brand list with the builds written in and the GREASE brand's major
padded to `N.0.0.0`, as Chromium pads it; `hint_arch` is the `sec-ch-ua-arch`
value (the Android pool's `arch` is Yandex's User-Agent token, a different
thing); `bitness`, `wow64` and `form_factors` are their hints verbatim. A Linux
identity has no `platform_version`, and the hint goes out as `""`, which is what
Chromium on Linux sends. Since 0.20 a desktop identity also names its machine:
`device_memory` (`"16"`: `device-memory` and `sec-ch-device-memory`), `dpr`
(`"1.25"`: `dpr` and `sec-ch-dpr`), `viewport` (`"1536x753"`: the three
viewport hints, the page area in CSS pixels; on Android a navigation reports
it scaled to 980 wide) and `color_scheme` (`sec-ch-prefers-color-scheme`); `reduced_motion`,
`reduced_transparency`, `rtt` (ms), `downlink` (Mbps) and `ect` may be set as
well, and otherwise come from `client_hints.values`, where the generators put
the defaults of the system — on Windows the capture machine's, on Android the
Pixel 7's. The phones of `scripts/android-devices.json` carry `panel`, `dpr`,
`screen`, `ram_gb` and `screen_source`, from which `gen-devices.py` writes
these fields. `rtt` and
`downlink` are the estimate before the noise the session adds per site. An
iOS identity's `os_version` is what `iPhone OS`
says — frozen at `18_7` by Safari 26 — and `version` what `Version/` says.

A delta inherits its parent's pool, template and hint values like any other
section, and most deltas on a pooled profile must not have them: the macOS
Safari profiles stand on the iOS captures, `edge-153-windows` on
`chrome-153-windows`, the transcribed iOS and iPadOS deltas on the iOS
captures. An explicit `"devices": []` removes the pool (and, under a desktop
parent, an empty `client_hints` removes the values, which would otherwise
carry the parent's brands and build); the generator writes both into every
such delta, and a profile without devices never reports `user_agent_varies`.

```json
"client_hints": {
  "values": { "sec-ch-ua-form-factors": "\"Mobile\"" },
  "order":       [ … the full navigation order with the hints … ],
  "fetch_order": [ … the same for fetch and subresources … ]
}
```

`order` is stored whole rather than as positions. A hint asked for that it
has no slot for — the machine, network and preference hints — goes where the
browser process puts it: the machine's and the network's before `sec-ch-ua`,
the preferences after the last User-Agent hint (STAGE45). `fetch_order` is a
starting point only on Chromium 129 and later: there the cluster of a page's
request — its own headers, the hints, User-Agent — is laid out the way Blink's
header map hands it to the network stack, computed per request from the names
it carries (rapidhash, as Blink hashes since 129; STAGE45 checked it against
88 requests of Chrome 155 and 156). On older profiles a subset of the hints
keeps the stored relative order.

Browsers that did **not** cut the device out of the string get it substituted
there too. Such a profile declares a template:

```json
"headers": {
  "user_agent": "Mozilla/5.0 (Linux; arm_64; Android 17; Pixel 7) … YaBrowser/26.8.2.121.00 …",
  "user_agent_template": "Mozilla/5.0 (Linux; {arch}; Android {android}; {model}) … YaBrowser/26.8.2.121.00 …"
}
```

`{model}`, `{android}` (the major version), `{platform_version}`, `{arch}`,
`{os_version}`, `{version}`, `{distro}` and `{full_version}` (the build,
which Yandex on iPhone writes: `YaBrowser/{full_version}.10 SA/3`) are
understood; a placeholder whose field the identity leaves empty becomes empty
text, which is how the generic Firefox Linux build loses the `Ubuntu; ` token. Without a `device=` the string
stays exactly as captured.

The library will not substitute a model into a `User-Agent` where there is no
template: a modern Chrome has no such string at all, and one would give the client
away faster than an identical device on every session would. Consistency,
however, is mandatory: if the string says "SM-S911B", `sec-ch-ua-model` says the
same.

## A value that depends on the method

Besides `value`, a pair in `headers.order` may carry `value_by_method` — an
override for particular methods:

```json
{
  "key": "accept-encoding",
  "value": "gzip, deflate, br, zstd, sdch",
  "value_by_method": { "POST": "gzip, deflate, br, zstd" }
}
```

It came out of a capture of Yandex Browser 26.8 on a Pixel 7: `sdch` goes out on
GET, HEAD, DELETE and PUT but not on POST — including a POST with an empty body.
The rule is about the method rather than the body, which is why it is described by
method.

The method name is compared case-insensitively. An empty string means a slot: on
that method the header does not go out if there is nothing to fill it with. A
`fetch` slot that takes its value from the navigational set carries the overrides
along with it.

## The trust_anchors extension

Chrome 152 lists in extension 0xCA34 the short identifiers of the roots it
trusts, and the server picks a chain by them. In a profile that is a list of
relative OIDs:

```json
"tls": {
  "trust_anchors": ["11129.9.13", "44947.2.15", "52580.200109.1.11"]
}
```

The order in the file is the order sent, on every connection of a session.
Chromium never moves it between the connections of one process. From 154 the
list is sorted bytewise before encoding (942bda4, "Sort TAI list"): Chrome
155.0.8059.40 sent one order over twenty connections and four launches
(2026-10-14). In 152 and 153 it sat in an `absl::flat_hash_set`
(`net/ssl/ssl_config_service.h`), whose iteration order is seeded per process —
the three Chrome 152 runs that gave three orders. Such a profile says so, and
each session draws one order for all its connections:

```json
"tls": {
  "trust_anchors": ["…"],
  "trust_anchors_order": "per_process"
}
```

The mode belongs to the list: a delta that brings a list of its own resets it,
so a sorted Chrome 155 on a Chrome 153 parent does not inherit the drawing. Until
0.17.1 the library drew a new order per connection, which no Chrome did.

The set follows Chrome's root store: 32 identifiers in 151 and 152, 28 from 153.
A capture writes its own list, in the order it shows (`curlpro capture` does,
since 2026-10-14): a delta without one inherits its parent's, and the inherited
list replaces the captured bytes — which is how Chrome 153 and 155 went out with
152's 32. A derived Chrome 154+ standing on a 153 capture carries that list
sorted (`scripts/derive-current.py`). The list is updated by editing data,
without a rebuild.

## Extensions in field form

`tls.cipher_suites`, `tls.compression_methods` (base64) and `tls.extensions`
describe a hello field by field instead of replaying its bytes — the form
`scripts/transcribe-tlsclient.py` writes. An extension is `{"type": ...}` with
the parameters its type takes: `groups` (supported_groups, key_share),
`algorithms` (signature_algorithms, compress_certificate,
delegated_credentials), `versions`, `modes` and `formats` (base64), `alpn`
(ALPN, application_settings, application_settings_new), `limit`
(record_size_limit). Two forms exist for what a source describes and no
browser captured here sends:

- `"alpn": []` on `application_settings` — an ALPS extension that names no
  protocol (tls-client's MeshAndroid); a missing `alpn` is still an error;
- `"always": true` on `padding` — the extension on every hello, empty where
  BoringSSL's rule (pad an unpadded hello of 256 to 511 bytes) would leave it
  out (tls-client's ConfirmedAndroid2, `WillPad: true`).

A top-level `tls.signature_algorithms` overrides the extension's list on every
build, and a parent's is inherited: a delta in field form standing on a parent
that has one writes its own, or the parent's list goes out.

## A QUIC hello from a capture

`quic.raw_client_hello` is a captured QUIC ClientHello, base64 — the handshake
message `cmd/quiccapture` assembles from the decrypted Initial's CRYPTO frames
(a TLS record is accepted too). It replaces the parrot's ClientHello: the
extensions as captured (shuffled when `tls.permute_extensions` is true), the
transport parameters in the captured order with the captured values. Those
uquic runs the connection on — the windows, stream limits, idle timeout,
`active_connection_id_limit`, `max_datagram_frame_size` — are typed values, so
the connection keeps what it advertises; `initial_source_connection_id` is
left for uquic to fill with the connection's own ID, a GREASE parameter and a
reserved version in `version_information` are drawn anew per connection, the
rest goes out as the bytes captured. `connection_options`, `send_initial_rtt`,
`legacy_version_information_id` and `grease_version_first` do not apply over a
capture; `quic.parrot` still frames the packet (CRYPTO fragmentation, padding,
the first packet number).

## A delta's own hello

A delta that brings a ClientHello of its own — `raw_client_hello`,
`extensions` or `client_hello_spec` — inherits nothing of what its parent said
about the parent's hello: not `trust_anchors` (with their order), not
`signature_algorithms`, not `alpn`. Its own values of them apply. Until 0.32 a
phone's hello without extension 0xCA34 under a Chrome parent failed to build
("trust_anchors is set, but extension 0xca34 is missing"), and one with it had
its list replaced by the parent's. `permute_extensions` and
`allow_blunt_mimicry` are still inherited: they say how a hello is sent, not
what is in it.

## What must break the loading of a profile

A profile has to be rejected rather than quietly degraded:
- an unknown extension name → an error (unless `allow_blunt_mimicry` is explicit)
- `pre_shared_key` among the extensions → an error: the capture was made on a
  resumed session, whereas a browser has `padding` in that place
- `trust_anchors` in the extension list → an error: the list is set by the
  `tls.trust_anchors` field, which the TCP and the QUIC hello both read
- a cycle in `based_on`
- a `settings_order` that does not cover every key in `settings`
- a profile that declares `http3` but does not declare `alpn` with `h3`

Quiet degradation is how curl-impersonate loses a non-standard TLS 1.3 cipher
order (it falls back to `kCiphersAESHardware` without a single warning). There is
no need to repeat that mistake.
