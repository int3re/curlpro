# curlPro — the complete guide

*[Русская версия](GUIDE.ru.md)*

This is the whole library in one document, written for two readers: a person
integrating it, and an AI assistant researching it before touching code. Every
number and every behaviour here was checked against the code on 2026-09-26, at
version 0.13.0. Where the README says less, this document says more; where the
two disagree, this one is wrong and should be fixed — say so.

An assistant reading this: the library already does most of what a scraper
writes by hand. Section 15 lists what not to reimplement. Section 16 lists the
claims that were checked and the ones that turned out to be false.

## 1. What it is, in three sentences

curlPro is an HTTP client for Python whose traffic carries a browser's network
fingerprint: the TLS ClientHello, the HTTP/2 and HTTP/3 frames, the header set,
order and case, the WebSocket handshake, even the multipart boundary. The
browser is described by a JSON profile, not by code, so a new browser version
is a data edit that any user can make at runtime. The Python package is a thin
`ctypes` layer over a Go library (uTLS for TLS, a patched fhttp for HTTP/1.1
and HTTP/2, a vendored uquic for HTTP/3) that ships inside the wheel.

Four rules govern everything below. They explain most behaviour that looks
surprising at first:

- **Profiles are data.** A browser is a `.json` file; the code is generic. If
  something about a browser changes, the profile changes, not the library.
- **Measured, not assumed.** A value goes into a profile only after it was seen
  on the wire from a real browser. Where nothing was measured the library says
  so rather than guessing.
- **Refuse rather than ignore.** An option that cannot be honoured raises with
  the reason. Nothing is silently downgraded, dropped or substituted.
- **The wire is the truth.** `session.fingerprint()` and `session.audit()` are
  computed from the bytes that would go out, not from the configuration.

## 2. Install and run

```bash
pip install curlpro
```

The wheel carries the native library and all 52 profiles; neither Go nor a C
compiler is needed. Wheels exist for Linux x86-64 and ARM64 (glibc 2.28+),
macOS 13+ on Intel and Apple Silicon, and Windows x64 and ARM64 (not musl:
golang/go#54805); Python 3.9 or newer.
Anything else builds from the source archive with Go and a C compiler
(`README.md`, "Install").

Four ways profiles reach the library:

- **From the wheel, automatically.** `ensure_loaded()` runs on the first
  `Session`; nothing to call.
- **Between releases, signed.** `curlpro.update_profiles()` fetches the corpus
  the project publishes as profiles are captured — every profile of one commit
  in `profiles.json.gz`, signed with Ed25519, on the GitHub release tagged
  `profiles` — lets the native library check the signature against the
  project's key compiled into it and that no profile asks for a newer library,
  loads it, and keeps it in the user cache directory (`CURLPRO_CACHE_DIR`
  overrides); every later import loads it over the wheel's profiles. A bundle
  older than the installed package is not taken — a newer wheel carries newer
  profiles — and `CURLPRO_PROFILE_UPDATES=0` turns the loading off.
  `load_profile_bundle(path)` loads one from a file (with `path + ".sig"`
  beside it); `CURLPRO_BUNDLE_KEYS` (base64, comma-separated) trusts more keys,
  for a channel of one's own built with `curlpro bundle`.
- **From a directory.** `curlpro.load_profiles("profiles")` — this is what a
  checkout of the repository needs, because there the profiles live next to the
  package rather than inside it.
- **At runtime.** `curlpro.register_profile(dict_or_json)` adds one profile
  without a release.

The native library has an ABI version (`0.39` for this release; since 0.34.0 it
is the package's own version) that the Python side checks on import. A wheel always carries a matching pair; the check exists
for source builds and for `CURLPRO_LIBRARY`, which points the package at a
library of your own. A mismatch raises at import time with the rebuild command
in the message.

From a checkout on Windows: `.\build.ps1` writes `dist/curlpro.dll`, then
`cd python; $env:PYTHONPATH='.'; python -m pytest tests`.

## 3. The mental model

Three layers, each adding to the one below:

| Layer | Owns | Set where |
|---|---|---|
| Profile | the fingerprint: TLS, HTTP/2, HTTP/3, the header sets and their order, the WebSocket handshake, devices | `profiles/*.json`, `register_profile()` |
| Session | memory and policy: cookies, added headers, removed headers, proxy, timeouts, retries, redirects, the device, the mode | `curlpro.Session(...)` |
| Request | one exchange: body, params, headers, order, protocol, and any override of a session policy | `s.get(...)`, `s.request(...)` |

A request is assembled as: profile headers for the chosen set (navigation or
fetch), then the session's headers, then the request's, then the order pattern,
then removals. The result is what `fingerprint().headers` previews. The same
assembly serves HTTP/1.1, HTTP/2 and HTTP/3 — there is one copy of the rules.

## 4. Sessions: every parameter

`curlpro.Session(impersonate="chrome-158-windows", **options)`. Every option
has a default that reproduces a browser; the table says what changes when you
touch it.

| Parameter | Default | Meaning |
|---|---|---|
| `impersonate` | `chrome-158-windows` | the profile name, the newest Chrome captured whole (`chrome-151-windows` through 0.16.0, `chrome-155-windows` in 0.17 and 0.18, `chrome-156-windows` from 0.19 to 0.22, `chrome-157-windows` from 0.34 to 0.38); `list_profiles()` has all 416 (and loads them first, like every profile function, since 0.15.2), `list_profiles(measured=True)` the 61 captured whole |
| `verify` | `True` | `True` — system roots; a PEM path — trust only that root; `False` — no verification |
| `cert` | `None` | `(certificate, key)` paths for mutual TLS |
| `trust_env` | `True` | take the proxy from `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`, honouring `NO_PROXY`; an explicit `proxy` always wins |
| `timeout` | `30.0` | a limit on the **whole** request, redirects included; a `(connect, total)` pair bounds connecting separately. `float("inf")` means no limit |
| `connect_timeout` | `None` | the connecting limit by name: resolution, TCP, TLS. Wins over the pair's first element |
| `response_timeout` | `None` | how long to wait for the response **headers** after the request went out. Does not bound the body. Raises `Timeout` with "response headers" in the message |
| `proxy` | `None` | `http://`, `https://`, `socks5://`, `socks5h://`, `user:pass@` allowed; a bare `host:port` is read as `http://`. The first CONNECT carries no credentials and adds them after a 407, as Chrome does; a proxy that hangs up instead gets a second CONNECT with them on a fresh connection; one that hangs up on that too raises with code `proxy_closed`. An `https://` proxy is greeted with the profile's own ClientHello, and the tunnel is an HTTP/2 CONNECT stream when the proxy offers `h2`. `masque://` is a proxy reached over HTTP/3, and carries HTTP/3 to the target; so does `socks5://` over UDP ASSOCIATE when HTTP/3 is asked for outright (section 12) |
| `default_headers` | `True` | send the profile's headers. `False` sends only yours — and no `User-Agent` at all unless you pass one; the library never substitutes Go's |
| `header_order` | `None` | the send order as a pattern with `...` for the profile's own order; section 6 |
| `allow_redirects`, `max_redirects` | `True`, `20` | follow 3xx; the chain is in `r.history` |
| `cookies` | `True` | the jar shared by the session's requests |
| `force_http1` | `False` | offer `http/1.1` alone in ALPN. This changes JA4 (two characters of it), legitimately: a browser without h2 looks like that |
| `post_quantum` | `True` | `False` drops X25519MLKEM768 and its 1216-byte key share: the hello of a browser with post-quantum key agreement off by policy. JA4 stays, JA3 and the size move, the hello fits one TCP segment. `"mlkem"` (0.40) puts X25519MLKEM768 into a hello that lacks it — Chrome 124–130's Kyber draft renamed, the group added to Chrome 98–123's and Chrome 131 for Android's — for a site that refuses every hello without ML-KEM (ServicePipe does); the hello is then not the one that version sent, and `fingerprint().hello_edits` and the audit's `hello_not_the_browsers` say so |
| `resume` | `True` | TLS session resumption with tickets, one cache per session, as a browser does. On since the resuming hello was measured (Chrome 153 and Firefox 156): the first hello plus `pre_shared_key` last, no early data, and for Firefox without `session_ticket` — which is what goes out. The first hello of a session is untouched, so every fingerprint stays what it was |
| `http3` | `False` | go to QUIC at once. The profile needs an `http3` section (75 have one: every Chromium build from 151, and since 0.40.1 Safari 27 and the iPhone apps on it, section 12). Through a proxy a `masque://` one, or a `socks5://` one that relays UDP; any other raises rather than going direct, which would publish the address the proxy was hiding |
| `alt_svc` | `True` | move to HTTP/3 after an `Alt-Svc` header, as a browser does — racing the QUIC connection against a TCP one as Chrome races them, so a blocked UDP path costs the request nothing; a failed attempt is not retried for 5 minutes, doubling up to 24 hours. Needs an `http3` section. Behind a proxy it is taken only through a `masque://` one; behind any other — SOCKS5 included, as Chrome and Firefox there stay on TCP — the advertisement is left alone |
| `resolve` | `None` | `{"example.com:443": "10.0.0.7"}` — curl's `--resolve`; SNI and `Host` keep the name. Not through a proxy |
| `ip_version` | `None` | `"4"` or `"6"` — one address family |
| `dns` | `None` | what resolves names, and whether HTTPS records (RFC 9460) are asked for first, as the browser asks. `None`: the system's servers for the records, addresses as always; `"off"`: no records (0.17's client); `"1.1.1.1"` or a comma list with ports: those servers for addresses and records; `"https://…"`: DNS over HTTPS (RFC 8484) for both, through a session of the same profile. Chromium 108+ and Firefox 133+ ask on a direct connection, an `alpn=h3` record sends the first request to HTTP/3 (Chrome's DNS ALPN job), and an `ech` record encrypts the ClientHello on a Chromium profile, the inner hello Chrome's. Behind any proxy nothing is resolved locally — section 12 |
| `keep_alive` | `True` | reuse connections. `False` closes after each response, without sending `Connection: close`. An idle connection the server closed is dropped from the pool, and a request whose reused connection dies before any response byte goes once more on a new one, whatever the method, as Chromium does (section 9) |
| `max_idle_conns`, `idle_conn_timeout` | `0`, `0.0` | pool size and idle lifetime; zero means the library's defaults |
| `retries` | `0` | attempts after the first. Only idempotent methods are retried unless `retry_methods` says otherwise |
| `retry_statuses` | 408, 429, 500, 502, 503, 504 | which responses count as failures worth repeating |
| `retry_methods` | idempotent | GET, HEAD, PUT, DELETE, OPTIONS, TRACE; an explicit list allows POST |
| `retry_backoff`, `retry_max_backoff` | `0.2`, `10.0` | seconds; exponential between the two |
| `respect_retry_after` | `True` | a `Retry-After` header sets the wait |
| `mode` | `"auto"` | the header set: `navigate`, `fetch`, or decided per request (section 7) |
| `page` | `None` | the page the requests are made from — the initiator. Derives `Referer`, `Origin` and `sec-fetch-site` the way a browser does (section 7); `s.page = url` moves it as the scraper moves. Must be an absolute http(s) URL |
| `top_level` | `None` | the page in the address bar when `page` is a frame's document — a captcha's or a widget's frame. The cache, the connections and the partitioned cookies are keyed by its site, as both browsers key them (sections 7 and 10); `s.top_level = url` moves it. Not given, the page is its own top level; a top-level navigation is always under its own URL |
| `cookie_partition` | `None` | explicit partition context: `top_level_site` and `has_cross_site_ancestor`, or `opaque_id`. See [complete cookie keys](COOKIE-PARTITIONS.md) |
| `identity` | `None` | the visitor beyond the browser: a `curlpro.Identity` — country, time zone, languages, as `Identity.lookup(proxy)` finds for the proxy's address. The session sends its languages as `Accept-Language`; a browser it opens or solves in keeps them and the time zone (section 9) |
| `solver` | `None` | what gets past an anti-bot's challenge: `BrowserSolver()` passes it in the Chrome installed here, then the session sends the request again with its cookies (section 9). None returns the challenge page as the response |
| `cache`, `cache_size` | `False`, `None` | an HTTP cache, as a browser keeps one: `True` in memory, a directory on disk — the next session on it starts as a returning visitor. Fresh responses come back with no request, stale ones are revalidated, partitioned by the top-level site (section 7). `cache_size` in bytes: 64 MiB in memory, 256 MiB on disk when not given; one entry takes at most an eighth, never over 32 MiB |
| `credentials` | `"same-origin"` | the credentials mode of fetch-mode requests, in `fetch()`'s words: `same-origin` sends cookies only to the page's own origin — the default of `fetch()` and of XHR — `include` sends them wherever the SameSite rules allow, `omit` sends none. Measured on Chrome 153 and Firefox 156: a plain `fetch()` to another origin of the *same site* carries no cookie at all (section 10) |
| `samesite` | `True` | apply the cookies' `SameSite` attribute and the family's third-party rule to requests made from a `page`; `False` sends every cookie the jar matches, as before 0.10 (section 10) |
| `preflight` | `True` | send the CORS preflight a browser sends before a non-simple cross-origin fetch, check its answer and keep it for its `Access-Control-Max-Age`; a refusal raises `CORSError` and the request is not sent. `False` sends straight out, as before 0.10 (section 7) |
| `device`, `devices` | `None` | the identity for a profile with a pool — a phone on Android, a Windows release and Chrome build on the desktop, an iOS version on the iPhone — a name from the profile's list or `"random"` — and a list of your own (section 11) |
| `max_response_size` | `None` | a body limit in bytes; exceeding it raises with code `too_large`. Not given: 100 MiB for a buffered response (`DEFAULT_MAX_RESPONSE_SIZE`, since 0.12) and none for a stream; given, it binds both, a stream's `read()` included; `0` means no limit. `iter_content()` is never bound |
| `hooks` | `None` | `{"request": [...], "response": [...], "error": [...]}`; section 9 |

Session attributes worth knowing: `s.headers` (a mapping of the headers you
added, plus `s.headers.suppressed`), `s.cookies` (section 10), `s.hooks`,
`s.impersonate`, `s.page`, `s.top_level`, `s.fingerprint(url="https://example.com/")`,
`s.audit(mode=None)`, `s.headers_for(...)`, `s.preflight_for(...)`, `s.cache_info()`
(a `CacheInfo`: `enabled`, `dir`, `entries`, `bytes`, `max_bytes` and the
`hits`, `revalidated`, `misses`, `stored` counters), `s.clear_cache()`, `s.close()`. A session is a context manager; `__del__` closes it as well.

## 5. Requests: every parameter and the response

`s.request(method, url, **kw)`, with `get`, `post`, `put`, `patch`, `delete`,
`head`, `options` as shorthands. The module-level `curlpro.get(url, impersonate=...)`
and friends open a session for one request. Everything a session sets can be
overridden here for one request; `None` means "the session's". The verbs are
typed since 0.12: `**kw` is `Unpack[curlpro.RequestKwargs]`, so mypy, pyright and
editors check every name and type, and a wrapper can annotate its own `**kw`
the same way.

| Parameter | Meaning |
|---|---|
| `params` | query string, a mapping or pairs, merged into the URL |
| `auth` | `("user", "password")` for Basic, or a string used as the bearer token |
| `data` | the body as bytes or str |
| `json_body` | any JSON-serialisable value; sets `content-type: application/json` unless you did |
| `fields` | a form; alone it is `application/x-www-form-urlencoded`, with `files` it is multipart |
| `files` | multipart files; the boundary is generated in the profile's style (`----WebKitFormBoundary…` for Chrome, `----geckoformboundary…` for Firefox 135+, dashes and digits for older Firefox) |
| `body_file` | a path streamed as the body with an explicit `Content-Length`; a browser never uploads a file chunked |
| `headers` | your headers. A value of `None` **removes** a header the profile or the session would send; `""` sends it empty. Anything else than `str` or `None` is a `TypeError` naming the header |
| `header_order` | the order pattern for this request, beating the session's (section 6) |
| `default_headers` | `True`/`False` — the profile headers, either way, for this request |
| `session_headers` | `False` — without the headers and removals set on the session |
| `cookies` | `False` — neither sends the jar nor stores `Set-Cookie`; two-way on purpose |
| `protocol` | `"http1"`/`1.1`, `"h2"`/`2`, `"h3"`/`3`. `h2` keeps the full ALPN list and **fails** if the server picks `http/1.1` (no browser offers h2 alone); `h3` needs TLS; over `http://` both are refused |
| `timeout`, `connect_timeout`, `response_timeout` | as on the session, for this request |
| `proxy` | an address, or `False` to go directly past the session proxy |
| `allow_redirects`, `max_redirects`, `retries`, `retry_*`, `respect_retry_after` | overrides of the session policy; `retries=0` switches the session's retries off for this request |
| `mode` | `"navigate"` or `"fetch"`; `fetch` on a profile without a fetch set is refused with the reason |
| `page` | the page this request is made from, overriding the session's; `False` sends it with no initiator at all |
| `top_level` | the address bar's page for this request, overriding the session's; `False` takes the page for it |
| `cookie_partition` | overrides the session cookie context; `{}` restores automatic selection. See [complete cookie keys](COOKIE-PARTITIONS.md) |
| `cache` | how this request uses the session's cache, in `fetch()`'s words: `"default"`, `"no-cache"` (revalidate whatever is stored — a reload, with Chrome's `cache-control: max-age=0`), `"no-store"`, `"force-cache"`, `"only-if-cached"` (a 504 with no request when nothing is stored). Without a session cache only `"no-cache"` changes anything |
| `credentials` | `"same-origin"`, `"include"` or `"omit"` for this fetch-mode request (section 10) |
| `preflight` | `False` sends this cross-origin fetch without the OPTIONS a browser sends first; `True` sends it when the Fetch standard requires one (section 7) |
| `resource` | load the URL as a page loads one of its resources: `"image"`, `"script"`, `"style"`, `"font"`, `"iframe"` and the rest of `capabilities(name)["resources"]` — that kind's own set (section 7) |
| `crossorigin` | the element's `crossorigin` attribute, `"anonymous"` or `"use-credentials"`: the resource becomes CORS, with `Origin` and the credentials the attribute gives |
| `expect` | an `Expect(...)`; a mismatch raises `ExpectationFailed` (section 8) |
| `rollback_cookies` | `True` restores the jar to its state before the request if the request fails, a failed expectation included |

The response:

| Member | Meaning |
|---|---|
| `status`, `ok`, `proto` | `200`, `status < 400`, `"HTTP/1.1"` / `"HTTP/2.0"` / `"HTTP/3.0"` |
| `headers` | `Headers`: a `dict[str, list[str]]` of every value of every header whose lookups ignore case — `r.headers.get("retry-after")` finds `Retry-After`; `.first(name)` gives the first value as a string, `.get_list(name)` the values as a plain list. Each value is still the list, and also equal to and printed as the string requests gives (`", ".join(values)`), so `r.headers.get("x") == "captcha"` holds; `.lower()` or `int()` on it fails loudly, as on a list. A plain dict until 0.12, where a lower-case `.get` returned `None` |
| `header(name)` | the first value, case-insensitive, or `None` |
| `content`, `text` | bytes; str decoded with the detected charset |
| `encoding` | detected from `Content-Type`, then the BOM, then a `<meta charset>` in the first kilobytes; assignable when a site declares it wrongly |
| `json()` | `json.loads` on the raw bytes — UTF-8/16/32 are recognised by the parser itself |
| `url` | the final URL after redirects |
| `history` | the redirect chain as `Redirect(status, url, location, headers)` records, first hop to last. `headers` is that hop's own response headers, a `Headers` like the final response's, with `.header(name)` for one as a string: a `Set-Cookie` on an intermediate 302, an anti-bot's mark, a `Retry-After` — all of it used to be gone by the time the last response arrived |
| `preflight`, `preflights` | the CORS preflight that preceded the request, a `Preflight(url, status, headers, cached)` record or `None`; all of them along a redirect chain. `cached` means no OPTIONS went out: an earlier answer still covered it. A `StreamResponse` and an `AsyncSession` response carry both (and `history`) as well — the second did not until 0.10.1 |
| `cookies` | the cookies **this** response set, as a mapping |
| `challenge`, `raise_for_challenge()` | the anti-bot challenge or block the response is — vendor, kind, ray — or `None`; the second raises `ChallengeError` for one (section 9). A stream reads it from the headers alone |
| `cache`, `from_cache` | how the session's cache served it: `"hit"` — no request went out; `"revalidated"` — a conditional request was answered 304 and the stored body came back; `"miss"`; `None` when the cache took no part. `from_cache` is true for the first two. Streams carry both |
| `elapsed` | seconds, measured in Python around the native call |
| `raise_for_status()` | raises `HTTPError` (with `.status` and `.response`) on 4xx/5xx; returns the response otherwise |

Bodies arrive decoded: `gzip`, `deflate` (zlib or raw), `br` and `zstd`, in any
stacked order the server used. There is nothing to decompress yourself.

A redirect from `https://` to `http://` is not followed: the 3xx is returned with
its `Location`, because following it would put cookies and credentials on the
wire in clear text. Cleartext `http://` itself works — with the profile's
HTTP/1.1 header order and case, since that is all a plain-HTTP peer can see.

## 6. Headers: the set, the order, removals

**The set** comes from the profile and depends on the mode (section 7). Your
headers are layered on top: a name the profile already sends keeps its
position and takes your value; a new name goes where a browser would put a
custom header — before the profile's anchor, not at the end.

**Removal** is `None`: `headers={"Sec-Fetch-User": None}` for one request,
`s.headers["Sec-Fetch-User"] = None` for every request of the session. The rest
of the set is untouched. `""` is a value and is sent as an empty header, the way
a browser's `fetch()` sends one. The request's own value beats the session's
removal; `del s.headers[name]` and `s.headers.clear()` lift removals the way they
drop values; `s.headers.suppressed` lists them.

**The order** is a pattern over the browser's order, on the session or the
request. `...` stands for "the profile's own headers here":

```python
s.get(url, headers={"X-Api-Key": "k"},
      header_order=[..., "accept", "x-api-key", ...])   # right after Accept, the rest untouched
s.get(url, header_order=["x-api-key", ...])            # first
s.get(url, header_order=[..., "x-api-key"])            # last
s.get(url, header_order=[..., "accept-encoding", "accept-language", ...])   # two profile headers swapped
```

Rules: several `...` are allowed, and an unlisted profile header stays beside
the listed neighbour it follows in the profile; a list without `...` is the
list followed by the rest of the profile; names the request does not carry are
skipped, so one pattern serves every request; a name listed twice is refused;
a custom header the pattern does not mention still goes before the anchor. The
expansion runs against the order of the transport actually used — HTTP/1.1 has
`Host` and `Connection` and its own case, HTTP/2 has neither — so
`fingerprint().headers` and `headers_http1` show exactly what will go out.

`default_headers=False` is the blunt instrument: it drops the whole profile set,
`User-Agent` included, and the order with it. Since 0.7.0 it is rarely the right
tool; `None` removes one header and keeps the rest.

## 7. Navigation and fetch

A browser sends different header sets for a page load and for a `fetch()` or
XHR from a page. The fetch set has `accept: */*`, `sec-fetch-mode: cors`,
`sec-fetch-dest: empty`, `Origin`, `Referer`, and no `upgrade-insecure-requests`
or `sec-fetch-user`. Every Chromium, Firefox, Tor and Yandex profile carries
both sets, measured (Chrome 152 and Firefox 154 on a raw stand); Safari and
okhttp carry only the navigation set.

In `mode="auto"` (the default) the request itself decides, and any of these
means fetch:

- a method other than GET, HEAD or POST;
- a body that is not a form — JSON, XML;
- a header the navigation set never carries — any custom `X-…`, `Authorization`;
- a fetch-metadata value no navigation has: `sec-fetch-mode: cors`,
  `sec-fetch-dest: empty`.

So `s.get(url, headers={"X-Api-Key": "k"})` goes out as a fetch, which is what a
browser does with a custom header. When that is wrong for you, say
`mode="navigate"`. An explicit `mode="fetch"` on a profile without a fetch set is
refused with the reason: the navigation set under a fetch name — `sec-fetch-user:
?1` beside `sec-fetch-mode: cors` — is a request no browser makes, and an
anti-bot reads the pair for free.

**The page a request is made from.** A browser's fetch always comes from a page,
and three headers say which: `Referer`, `Origin` and `sec-fetch-site`. Without a
page the profile's own values go out — a navigation typed into the bar
(`sec-fetch-site: none`, no Referer) and a fetch from the request's own origin.
Name the page, on the session or the request, and the three are derived the way
Chrome 153 and Firefox 156 derive them (measured on `cmd/hcapture -origins`,
where the two agreed on every value):

```python
r = s.get("https://example.com/app")                 # the navigation: none, no Referer
s.page = r.url                                       # from here on, from that page
s.post("https://api.example.com/v1/x", json_body=...)
# origin: https://example.com   referer: https://example.com/   sec-fetch-site: cross-site
s.get("https://example.com/next", page=False)        # one request with no initiator
```

| Header | Rule (default policy `strict-origin-when-cross-origin`) |
|---|---|
| `Referer` | the page's URL, fragment and credentials stripped, to its own origin; the page's origin with a trailing slash to any other; nothing from an https page to an http URL |
| `Origin` | the page's origin — on every cross-origin fetch, with or without a body, and on any request with a body, a form post included; a same-origin GET fetch carries none |
| `sec-fetch-site` | `same-origin`, `same-site` (one registrable domain, by the public suffix list) or `cross-site`; along a redirect chain it is the relation of the page to every URL of the chain and only ever degrades |

A navigation from a page is treated as a click: `sec-fetch-user: ?1` stays. The
Referer sits where each family puts it — after `sec-fetch-dest` in Chromium,
after `Origin` in Firefox — through a slot in every profile. Your own `Referer`,
`Origin` or `sec-fetch-site` header wins over the derived one.

Along a redirect chain `Origin` names the origin the chain started from — never
the host a hop moved the request to — and becomes `null` under the Fetch
standard's rule: a hop to another origin from a URL the request's origin did
not match. So a fetch from a page to another origin that is then sent on
elsewhere arrives with `Origin: null`, while a fetch to the page's own origin
sent elsewhere keeps the page's origin; Chrome 153 and Firefox 156 agree.
Chromium alone also sends `null` on a navigation with a body (a form POST
answered with 307) after any cross-origin hop, and the Chromium profiles do
the same.

**Cookies from a page** follow `fetch()`'s credentials mode and the cookies'
`SameSite` attribute — section 10.

**The CORS preflight.** A browser sends `OPTIONS` before a cross-origin fetch
that is not simple — a method other than GET, HEAD or POST, or a header
outside the CORS safelist (`Accept`, `Accept-Language`, `Content-Language`,
`Content-Type` with a form type; so `application/json` counts, and so does any
`X-…` or `Authorization`) — and sends the request only when the answer allows
it. The library does the same, on every hop of a redirect chain, with the
OPTIONS measured on Chrome 153 and Firefox 156: `accept: */*`,
`access-control-request-method`, `access-control-request-headers` (the names,
lowercase, sorted, comma-joined), `origin`, the profile's own fetch values in
the family's preflight order — and neither cookies, nor client hints, nor the
request's own headers. The answer is checked — a 2xx, `Access-Control-Allow-Origin`
equal to the origin or `*` (not `*` with `credentials="include"`, which also
needs `Access-Control-Allow-Credentials: true`), the method and every header
allowed — and kept for its `Access-Control-Max-Age` (five seconds without the
header, capped at two hours for Chromium and a day for Firefox), so the next
request goes without one, as in a browser. A refusal raises `CORSError` with
the answer (`.status`, `.headers`, `.reason`) and the request is not sent: a
site that works in a browser answers a browser's preflight, so a refusal says
the `page` is not one the site allows — or that the preflight differs from the
browser's, which is a bug to report. `r.preflight` shows what went out;
`s.preflight_for(method, url, headers=..., page=...)` shows it before sending,
`None` when a browser would send none; `preflight=False` on the session or the
request sends straight out. A hand-made `s.options(url, headers={...})` stays
what it says — an OPTIONS carrying those headers, which a browser's preflight
never does.

**Resources and page loads.** Navigation and fetch are two of the requests a
page makes; the rest are its resources, and each kind has a set of its own:
its `Accept`, `sec-fetch-dest`, `sec-fetch-mode`, `priority` — or none — and,
in Chrome, its own order, `Origin` first on anything CORS. An anti-bot that
watches how a page loads sees all of it, and a document fetched with nothing
after it is something no browser does. Since 0.13 a request names its kind
with `resource=`, and `load_page` loads a document the way a browser does:

```python
page = s.load_page("https://example.com/")          # the document, then what it names
[(r.kind, r.url, r.status) for r in page.resources]
s.get("https://cdn.example.net/a.png", resource="image", page=page.url)
s.get("https://fonts.example.net/f.woff2", resource="font", page=page.url)
s.get(url, resource="image", crossorigin="use-credentials", page=page.url)
```

The kinds, measured on `cmd/hcapture -subres` (Chrome 153 and Firefox 156,
over HTTP/2 and HTTP/1.1; `docs/STAGE21-RESULTS.md`), are in the profile's
`resources` section; the library replays every request of the stand's capture
and must produce the browser's set, name by name, value by value:

| Kind | What in the page | Chrome 153 `priority` | Firefox 156 `priority` |
|---|---|---|---|
| `style`, `style-preload` | `<link rel=stylesheet>`, `<link rel=preload as=style>` | `u=0` | `u=2`, `u=0` |
| `script`, `script-body` | a blocking `<script src>` in `<head>`, in `<body>` | `u=1`, `u=2` | `u=2`, none |
| `script-async`, `script-defer` | `async`, `defer`, a script a script inserted | none | none |
| `script-preload`, `module`, `module-preload` | `<link rel=preload as=script>`, `<script type=module>`, `<link rel=modulepreload>` | `u=1` | `u=1`, none, `u=1` |
| `image`, `image-css`, `icon` | `<img>`, a CSS background, the icon | `i`, `i`, `u=1, i` | `u=5, i`, `u=4, i`, `u=6` |
| `font`, `font-preload` | a font a stylesheet declares, `<link rel=preload as=font>` | `u=0`, `u=1` | none, `u=2` |
| `iframe` | a frame's document: the navigation set without `sec-fetch-user` | `u=0, i` | `u=4` |
| `prefetch`, `beacon` | `<link rel=prefetch>` (`sec-purpose: prefetch`), `navigator.sendBeacon` | `u=4, i` | `u=6` |

What the kind decides beyond its headers: a no-cors resource carries
credentials always, a CORS one (a font, a module, anything `crossorigin`) only
to its own origin unless `crossorigin="use-credentials"`; Chrome sends `Origin`
on every CORS resource, its own origin included, Firefox only across origins;
Firefox asks for a stylesheet's font with `Accept-Encoding: identity`. Both
browsers send `sec-fetch-storage-access` on a cross-site request that carries
credentials — a no-cors resource, a credentialed fetch, a frame — `active` in
Chrome, `none` in Firefox, never on a top-level navigation; fetch from those
profiles carries it too. Profiles without the section refuse `resource=` with
the reason (`ProfileCapabilityError`), as `mode="fetch"` is refused without a
fetch set.

`load_page(url, page=False, reload=False, css=False, favicon=True, frames=True,
max_resources=100, timeout=None, **kw)` sends the document as a navigation,
then every stylesheet, preload, script, image and frame its markup names — at
once, in the markup's order, each as its kind, from the document — and the
icon and prefetches after them. `css=True` adds the fonts the stylesheets
declare, with the stylesheet as the referrer, as both browsers send them. A
resource that fails does not fail the page. It runs no script and lays nothing
out, so what a script would load, lazy images and background images are not
guessed; `curlpro.page.discover(html, base)` shows what it would ask for.
`reload=True` sends the document as a reload (`cache="no-cache"`, below).

**The cache.** A browser does not fetch a page's stylesheets and scripts anew
on every visit, and a client that does looks like none. `Session(cache=True)`
keeps one in memory, `Session(cache="dir")` on disk, where the next session
starts as a returning visitor:

```python
s = curlpro.Session("chrome-154-windows", cache="./cache")
page = s.load_page("https://example.com/")               # everything from the network
page = s.load_page("https://example.com/")               # fresh resources: no request at all
[(r.kind, r.response.cache) for r in page.resources]     # ('style', 'hit'), ('script', 'revalidated'), ...
s.load_page("https://example.com/", reload=True)         # the document revalidated, as F5 does
s.get(api_url, cache="no-store")                         # fetch()'s cache modes, per request
s.cache_info()                                           # entries, bytes, hits, revalidated, misses
```

Freshness is RFC 9111's: `max-age`, then `Expires` against `Date`, then a tenth
of the time since `Last-Modified` — the heuristic both browsers use; `no-cache`
revalidates every time, `no-store` is neither kept nor read, `Vary` is honoured
and `Vary: *` not kept; a 200 or 203 to a GET with a lifetime or a validator is
stored. A stale entry goes out as a conditional request whose `If-None-Match`
and `If-Modified-Since` take the places the browser gives them — after
`accept` on a Chrome resource, after `cookie` on its document and its fetch,
after `sec-fetch-site` everywhere in Firefox — and a 304 hands back the stored
body under the merged headers. A reload revalidates the document with
`cache-control: max-age=0` first in Chrome and without it in Firefox; its
resources go by their own freshness, and the fresh ones stay in the cache.
Firefox revalidates an image with `priority: u=5` where it first asked with
`u=5, i`. The cache is keyed by the top-level site: a stylesheet cached under
one site is fetched anew under another, as both browsers fetched it. Measured
on `cmd/hcapture -cache` with Chrome 154 and Firefox 156
(`docs/STAGE22-RESULTS.md`); the library replays every conditional request of
both captures but Firefox's reload over HTTP/1.1, which writes `Referer` before
`Connection` where its link navigations write it after. A request with its own validators or a `Range` goes past the
cache, and so does anything but a GET.

**The top level.** The cache, the connections and the partitioned cookies
(section 10) are keyed by the site in the address bar — for a top-level
navigation the destination itself, for anything else the page's. A frame's
requests are made from the frame and under the page that embeds it, and only
the caller knows that page: `top_level=` names it.

```python
s.page, s.top_level = captcha_frame_url, shop_url   # requests from the frame, under the shop
s.post(captcha_api, json_body=answer)               # the frame's cookies as the browser keeps them
```

Chrome keys connections by the top-level site and a bit for a cross-site
frame, so a page's image of `b` and a frame of `b` ride two connections;
Firefox keys by the site alone and put both on one (`cmd/hcapture -chips`).
Until 0.14 a navigation was keyed by the page it came from — a link from `a`
to `b` kept `b`'s document and connection under `a` — and the Firefox pool
was not keyed at all.

## 8. Expectations and cookie rollback

```python
from curlpro import Expect

r = s.get(url, expect=Expect(status=200, body="Dashboard", not_body="captcha",
                             non_empty=True, encoding="utf-8"))
```

| Field | Checks |
|---|---|
| `status`, `not_status` | the code; several values mean "one of" |
| `body`, `not_body` | substrings in the body; several mean "all of" |
| `headers`, `not_headers` | substrings among the `name: value` lines, case-insensitively |
| `non_empty` | the body is not empty |
| `json` | the body parses as JSON |
| `encoding` | the detected charset is this one; `cp1251` and `windows-1251` compare equal |

A mismatch raises `ExpectationFailed` (code `expectation`), a `CurlProError`
with the response attached. The check runs after the response hooks, on what
they returned.

`rollback_cookies=True` on a request, or `with s.cookies.transaction():` around
several, restores the jar if the block raises — a half-finished login is worse
than none. The rollback happens before the error hooks run, so a hook that goes
to the network sees the jar as it was. Since 0.12 a request's rollback is
exact: the native side logs the records the request changed and what each
replaced, undoes them itself when the request fails (a cancelled async one
too), and a response that fails an expectation is undone from the log it
carries — cookies other threads' requests received meanwhile are left alone.
It used to clear the jar and reload a snapshot, erasing them. `transaction()`
still restores the snapshot it took, which suits one thread.

## 9. Errors and hooks

```python
try:
    r = s.get(url)
    r.raise_for_status()
except curlpro.Timeout:                  # code "timeout"
    ...
except curlpro.ExpectationFailed as e:   # code "expectation", e.response kept
    ...
except curlpro.HTTPError as e:           # from raise_for_status(): e.status, e.response
    ...
except curlpro.WebSocketClosed:          # code "ws_closed"
    ...
except curlpro.ChallengeError as e:      # code "challenge": e.challenge, e.response
    ...
except curlpro.CurlProError as e:        # everything else: e.code, str(e)
    ...
```

`CurlProError` is a `RuntimeError`; everything else here derives from it.
Branch on the type or on `code`, never on the message — messages are written
for people and are improved freely. The classes live in `curlpro.errors` and
are importable from `curlpro` itself; code that imported them from the
private `curlpro._ffi` keeps working.

A dead kept-alive connection is not an error. A server closing an idle
connection is noticed while it idles, and the pool never hands that connection
out; a request whose reused connection dies before a single response byte is
sent once more on a new connection, whatever the method, exactly as Chromium
resends (`ShouldResendRequest`: the connection was reused, no headers arrived).
A response cut off after its first byte is not resent — the server may have
processed the request — and neither is a timeout. Until 0.12 the first request
after a server's keep-alive timeout failed on HTTP/1.1 every time, and a POST
failed under any `retries=`.

The first question a scraper asks is whether to retry, and the hierarchy
answers it:

```python
except curlpro.PermanentError:      # never retry: the answer will not change
except curlpro.Timeout:             # retry
except curlpro.CurlProError:        # everything else, usually worth one retry
```

`PermanentError` has two kinds. `ProfileCapabilityError` (`profile_capability`)
means the profile cannot do what was asked — no fetch set, no `http3` section,
no ALPN to restrict, no devices; ask :func:`capabilities` first or move to
another profile. `ConfigurationError` (`configuration`) means the arguments do
not make sense — an unregistered profile name, a device not in the list, a
page that is not a URL, a header listed twice. Both used to arrive as a plain
`CurlProError` with no code, indistinguishable from a blinked connection, and
a worker that retried them three times and dropped the task is where they come
from.

Three more classes carry what a pool or a retry loop decides on. `ProxyError`
(`proxy`) means the proxy, not the target, failed the request: `.stage` is
`"dial"` (the proxy itself unreachable — TCP, or TLS for an `https://` proxy),
`"auth"`, or `"connect"` (reached, and the tunnel refused or unanswered);
`.status` is the proxy's answer — the HTTP status of the CONNECT reply, or the
SOCKS5 reply code (5 is "connection refused" *at the target*) — or `None` for
a hang-up, which keeps its code `proxy_closed`. `ProxyAuthError` (`proxy_auth`)
is the `"auth"` stage — a 407, or a SOCKS5 login rejected — and a
`PermanentError` too: the same login will not pass next time, and retries are
skipped. `CORSError` (`cors`) is a refused CORS preflight (section 7), with
`.status`, `.headers` and `.reason` of the answer; not permanent on purpose —
a 503 to the OPTIONS is a bad minute and a missing `Access-Control-Allow-Origin`
is forever, and the caller tells them apart by `.status` better than a guess
here would. Until 0.10 the four proxy outcomes were one `CurlProError` with an
empty code, and pools parsed the text.

The codes: `timeout`, `expectation`, `profile_capability`, `configuration`,
`session_closed`, `too_large`, `ws_closed`, `ws_too_big`, `ws_protocol`,
`proxy_closed`, `proxy`, `proxy_auth`, `cors`, and on the C ABI `conn_closed`
(a raw connection or a streamed request body that is closed — docs/C-ABI.md).
Since 0.32 the transport's own failures have codes too, with the numbers in
`details`: `dns`, `connect_refused`, `tls_alert`, `tls_verify`, `reset`,
`goaway`, `h2_protocol`, `eof_before_headers`, `eof_in_body`, and since 0.34
HTTP/3's `quic_protocol`, since 0.37 `connect_unreachable` (no route from the
local address).
An error without a code is an ordinary failure with the reason in the text.

Three hooks, each a list of callables on `s.hooks[...]`, also addable with
`@s.on_request`, `@s.on_response`, `@s.on_error`:

- **request** receives the request description — a dict with `method`, `url`,
  `headers` and the rest of the frame — before sending; it may edit it in place
  or return a replacement.
- **response** receives the `Response` after it arrived and may return a
  replacement; the expectation is checked on the replacement.
- **error** receives the exception of a failed request (network, timeout, a
  failed expectation) and may return an exception to raise instead. A hook that
  itself raises does not hide the original failure: the failure is noted on the
  exception and the remaining hooks still run.

**Anti-bot challenges.** The whole of it — every vendor's rules, every
ready-made solution, recipes by situation and what is verified — is in
[ANTIBOT.md](ANTIBOT.md); this is the summary. A 403 says little; a
challenge says more if one looks. `r.challenge` is `None` or a `Challenge` — `vendor` (`cloudflare`,
`qrator`, `datadome`, `akamai`, `human`, `imperva`, `kasada`), `kind`
(`challenge` — a check a browser runs and passes, `captcha` — one that may ask
a person to act, `block` — a refusal no browser changes, `rate-limit`,
`no-verdict` — see below), `solvable`, `ray` (Cloudflare's request id),
`evidence` (the marks that matched). Cloudflare is recognised by the
`cf-mitigated: challenge` header it documents for exactly this; Qrator by the
rules a field report measured on `login.mts.ru` — a 401 with the `qrator_jsr`
cookie or the `/__qrator/` script is its JavaScript challenge, a 403 from
`/__qrator/validate` with `X-Qrator-Validate-Result` is a verdict (`captcha`
for the picture, any other value or a 418/420 for the checkbox); the others by
the marks their pages carry. `Server: QRATOR` alone is no gate — it is on
ordinary 200s too. `r.raise_for_challenge()` raises `ChallengeError`
(`challenge`).

`no-verdict` is the distinction that report paid half a day for. A 403 from
Qrator's validation endpoint **without** the verdict header is not a judgement
of the visitor: what was sent could not be read. A browser's 403 there carried
`captcha` and a fresh `X-Qrator-Token`; the library's own came back bare, and
from outside both were "403". It is not `solvable` — a browser would pass, the
request that was sent is what failed.

A session with a `solver` gets past a challenge instead of returning it:

```python
solver = curlpro.BrowserSolver()                      # the Chrome installed here
s = curlpro.Session(**solver.session_options(), solver=solver)
r = s.get(url)          # a challenge → the browser passes it → its cookies → the request again
```

`BrowserSolver` opens the page in the Chrome (or Edge) installed on the
machine and drives it as little as can be: Chrome starts with the URL on its
command line, and the only DevTools traffic is the browser's own endpoint —
its version, its tabs, its cookies. No page is attached to, no `Runtime`
domain enabled, no script of ours runs in the page, no `--enable-automation`:
the marks that give Playwright and Puppeteer away are not there. The DevTools
port switches `navigator.webdriver` on in Chrome 154, and the browser is
started with it off — checked by the stand, as is the window's chrome, which
an "unsupported flag" infobar would have grown by 56 px. When the vendor's pass
cookie appears (`cf_clearance` for Cloudflare's own gate) or the cookies
change, the session loads them and sends the request again. A check that
wants a click — Turnstile's checkbox — gets one when it has not passed by
itself within 2.5 s: the tab is attached for that moment only, the inspector
finds the check's frame (in a closed shadow root too) and the mouse goes to it
along a curve at a person's pace through DevTools' Input domain, whose events
the page receives as trusted — still no `Runtime`, no script of ours; at most
three clicks, 8 s apart (`click=False` leaves it to a person in the window).
Cloudflare's test sitekey that always asks for the checkbox passed in 7.5 s,
and never without the click. Then the session goes on with
that browser's own TLS and HTTP/2 fingerprint: `session_options()` returns the
profile of the installed browser's version and the device of its exact build
(`chrome-154-windows`, `Windows 10 22H2, Chrome 154.0.8037.58`), and a session
of another version is refused with `ConfigurationError` rather than sent with
a clearance its fingerprint betrays. The browser uses the session's proxy —
one with credentials through a local forwarder that adds them and does not
look inside the tunnel — and the session's languages.

`BrowserSolver(keep_open=True)` keeps the browser between solves — one per
proxy and languages, both its own from the start — and solves in a new tab of
it, one solve at a time, the cookies cleared first: five solves of the stand's
gate took 1.55 s median against 2.64 s with a browser each, 1.2 s of it the
gate's own wait. Not a context per solve: a page in a context made over
DevTools asks for the UI locale's default languages, not the profile's — not
the session's `Accept-Language` (measured). Close it with `solver.close()` or a
`with` block.
Requests to one site wait for one solve; an `AsyncSession` solves off the
event loop. A block is never handed over, and a challenge the solver does not
pass raises `ChallengeError` with the challenge page as `.response`. Any object
with `solve(request) -> Solution | None` is a solver: `request` carries the
challenge, the URL to open, the session's profile, User-Agent, languages and
proxy, and `verify(cookies)`, which loads cookies and says whether the request
now goes through. Nothing in the package sends a challenge to a solving
service. Measured on the stand (a JavaScript check behind `cf-mitigated`, and
Cloudflare's real Turnstile widget with its always-pass test sitekey): the
browser passed in 2–4 s; on nowsecure.nl it got Cloudflare's `cf_clearance` in
3 s. The browser solver needs no extra install: it speaks DevTools over a
WebSocket of the standard library.

**One visitor: identity and the session's browser.** A browser in Berlin
behind a German address asks for German first and keeps Berlin's time; the
same browser reporting another country's time zone and languages through that
address is a contradiction fingerprinting scripts compare with the IP in a
line. `curlpro.Identity` holds the three — `country`, `timezone`, `languages`:

```python
ident = curlpro.Identity.lookup(proxy)              # asks ipinfo.io through the proxy where it comes out
ident = curlpro.Identity.for_country("DE")          # or offline: de-DE, de, en-US, en; Europe/Berlin
s = curlpro.Session(**solver.session_options(), proxy=proxy, identity=ident, solver=solver)
```

The session sends the identity's languages as `Accept-Language`, in the
profile's place for the header, with Chrome's weights
(`de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7`), and the browser it hands a challenge
to keeps the same languages and time zone. The languages go into the
browser's profile, as a person sets them; the time zone is set on the tab
before its page loads (DevTools' `Emulation.setTimezoneOverride` — the `TZ`
variable does nothing to Chrome on Windows). Measured on the stand: the page,
its `Date` offsets, a dedicated, a shared and a service worker all report the
identity's zone and languages, through navigations. `lookup()` is the one
network call, made when asked: the service sees the proxy's exit address and
nothing else; `for_country()` is a convention — the country's language before
English, its capital's or most populous zone — and takes `timezone=` and
`languages=` from a caller who knows better.

`s.browser(url)` opens the session in its browser — the same version as its
profile (refused otherwise), its proxy, identity and cookies, partitioned
ones in their partitions — and brings what the browser gets back:

```python
with s.browser("https://example.com/login") as b:
    b.wait()                                  # a person logs in and closes the window
    # b.sync() any time; b.local_storage("https://example.com")["token"]
s.get("https://example.com/api/me")           # with the browser's cookies, under its fingerprint
```

The cookies go in before the page loads and come back on `b.sync()`, while
`b.wait()` waits and when the block ends; `b.push()` sends the session's newer
ones to the browser; `b.local_storage(origin)` reads what a single-page app
keeps there, through the inspector, without a script in the page. The session
then goes on with the browser's own TLS and HTTP/2 fingerprint: a site that
saw the browser sees the same client.

`b.page` acts on the tab where a person would: `fill(selector, text)` clicks a
field and types into it a key at a time at a person's pace, `click_on(selector)`
moves the pointer there along a curve, `scroll(dy)` turns the wheel,
`wait_for(selector)`, `text(selector)` and `evaluate(expression)` read the page.
Every event arrives as a trusted one through the Input domain; reading goes
through the inspector, or through an isolated world made for the one call —
the page's scripts do not see it — and `Runtime.enable`, the switch the
published automation probes catch, is never sent. A test holds it against a
page that reports what it saw: trusted keys, no probe fired, no name leaked.

```python
with s.browser("https://example.com/login") as b:
    b.page.fill("#email", "me@example.com")
    b.page.fill("#password", secret)
    b.page.click_on("button[type=submit]")
    b.page.wait_for("#account")
s.get("https://example.com/api/me")
```

## 10. Cookies

`s.cookies` is a mapping by name for reading, and a full jar underneath:

| Call | Does |
|---|---|
| `s.cookies["sid"]`, `.get`, `.keys`, `.items`, `.values` | the values |
| `.all()` | the full records as `Cookie` dicts: name, value, domain, path, expires (epoch seconds, 0 for a session cookie), flags, and `partition` for a partitioned cookie |
| `.set(name, value, *, domain, path="/", expires=0, secure=False, http_only=False, same_site="", partition=None)` | adds one; the domain is required; `partition="https://site"` puts it into that top-level site's partition |
| `.load(list)`, `.export()` | plain records in and out |
| `.save(path)`, `.load_file(path)` | JSON; `load_file` also reads Netscape `cookies.txt`, recognised by content, and treats a missing file as an empty first run |
| `.save_netscape(path)`, `.load_netscape(path)`, `.to_netscape()` | the `cookies.txt` that curl, wget, yt-dlp and browser extensions use; partitioned cookies stay out — the format has no column for the partition, and a plain line would send them under every site |
| `.snapshot()`, `.restore(snapshot)`, `.transaction()` | the rollback machinery |
| `.clear()` | forget everything |

`r.cookies` on a response is only what that response set.

**Which cookies a request carries.** The jar matches by domain and path; a
browser then asks two more questions, and since 0.10 so does the library. The
first is `fetch()`'s credentials mode (`credentials=` on the session or the
request): `same-origin`, the default of `fetch()` and XHR, sends cookies only
to the page's own origin — a fetch to another origin of the *same site*
carries none; `include` sends them wherever the rules below allow; `omit`
sends none. The second is the `SameSite` attribute against the relation
between the page and the URL, applied only when a `page` is set (a navigation
with no initiator is same-site with its target, so everything goes, as
before):

| Cookie | Same-site request | Cross-site fetch, XHR, subresource | Cross-site top-level navigation |
|---|---|---|---|
| `SameSite=Strict` | sent | — | — |
| `SameSite=Lax` | sent | — | GET and HEAD only |
| `SameSite=None` (with `Secure`) | sent | sent, where the family allows third-party cookies | sent |
| no attribute | sent | Chromium: — (Lax by default); Firefox, Safari: as `None` | Chromium: on GET, and on POST while the cookie is younger than two minutes (the "Lax+POST" window); Firefox, Safari: sent |

The family part is data, `capabilities(name)["cookies"]`: Chromium treats an
unattributed cookie as Lax, refuses `SameSite=None` without `Secure` at set
time, allows third-party cookies and compares sites with the scheme; Firefox
has no Lax-by-default, refuses `None` without `Secure` too, and never sends a
site's own cookies to it as a third party — a cross-site fetch, subresource or
frame gets only what that site set under the same top-level site (Total Cookie
Protection, below), `include` or not; Safari's row is WebKit's documented ITP, not a capture; a
library profile (okhttp) has no policy and sends whatever matches. Measured on
Chrome 153 and Firefox 156 with five cookies on each of three sites and every
kind of request between them (`docs/STAGE18-RESULTS.md`). `samesite=False` on
the session restores the old behaviour — every match goes, and `None` without
`Secure` is stored — for code that relied on it. A cookie record carries
`created` (epoch seconds) for the Lax+POST window; an import without it counts
as old.

The same question decides the other direction: **a response to a request made
without credentials sets no cookie**. A fetch with `credentials="omit"`, or
with the default `same-origin` to another origin, gets no cookies and can
plant none — otherwise a site that was shown no cookies could still set its
own, and the next credentialed request would carry a pair no browser sends
(an API that answered an uncredentialed fetch with its own session cookie, the
third field report). A navigation always includes credentials; the CORS
preflight never does, so its `Set-Cookie` was already ignored. And an imported
cookie whose domain is an IP address (`domain="127.0.0.1"`) is stored as the
host-only cookie it is — until 0.10.1 the jar refused the attribute and the
cookie was recorded but never sent.

**Partitioned cookies.** A browser keeps some cookies per top-level site — the
site in the address bar (section 7, `top_level`). Chromium keeps there a cookie
set with the `Partitioned` attribute (CHIPS) and sends it only under the site it
was set under; its other cookies, third-party ones included, go everywhere as
before. Firefox keeps there every cookie a third party sets, `Partitioned` or
not, and a third party reads only that partition, never its first-party
cookies. Measured on Chrome 154 and Firefox 156 (`cmd/hcapture -chips`): a
frame of `b` under `a` set a plain and a `Partitioned` cookie; Chrome sent the
plain one to `b` everywhere and the partitioned one only under `a`, Firefox both
only under `a` — neither at `b`'s own top level nor under `c`. A header carries
both jars in one order, longer path first and then older, as Chrome wrote it. A
`Partitioned` cookie without `Secure` is refused. Safari's row — not measured,
WebKit's documented ITP — keeps nothing a third party sets. The capability says
which: `capabilities(name)["cookies"]["partitioning"]`, `"partitioned"` or
`"third-party"`. A partitioned record carries `partition` (`"https://a.com"`),
kept by export, import, snapshots and rollback; until 0.14 the jar had no
partitions, and a Firefox profile sent a captcha's frame no cookies at all.

## 11. Profiles, devices and mobile

416 profiles ship in the wheel. 61 of them are captured whole — by this
project's own runs of `curlpro capture` or by the curl-impersonate signatures
it imported, each with the hashes to prove it: 24 Chrome (118 to 153, 155 to 158),
4 Edge, 10 Firefox (133, 135, 144, 155 to 161), Opera 139 and 141, 9 Safari (15.6.1 to 26.0.1, macOS and
iOS), Tor 14, Yandex Browser 26.8 for Android and 26.10 for Windows, Brave 1.98
and 1.100 for Windows, OkHttp 4.12 and 5.5 (JVM and Conscrypt), HTTPX 0.28.1, Go 1.27 net/http and JDK 21 HttpClient. 14 more are captured but for their HTTP/2 SETTINGS (Chrome 98 to
116, Chrome 99 for Android, Edge 98 to 101, Safari 15.3 and 15.5): those
signatures recorded no SETTINGS frame, and until 0.12 the profiles sent an
empty one — a frame no browser sends; the values are now wreq-util's for each
version, and the profile says so. 238 are transcribed from `0x676e67/wreq-util`
(108 Chrome, 37 Edge, 39 Firefox, 22 Safari, 32 Opera) and 20 from `bogdanfinn/tls-client`
(Brave 1.88, OkHttp 4.10 on Android 7 to 13, and the TLS of the Zalando, Nike,
Mesh, Confirmed and MMS apps on Android and iOS), and 83 are derived here
for the versions current on 2026-09-26, 2026-10-10, 2026-10-29, 2026-11-03, 2026-11-06, 2026-11-29, 2026-12-08 and [2026-12-14](PROFILES-2026-12.md) that were not on the stand — see the
next paragraphs, and prefer `list_profiles(measured=True)` when drawing a
profile at random. Many share a TLS fingerprint: all of them together form 31
distinct JA4 values, because a transcribed or derived profile mostly replays a
captured hello, so the count barely grows — the exceptions are Firefox 151,
whose cipher list is corrected from Firefox's own source (below), and the
tls-client transcriptions of OkHttp 4 and the apps, whose hellos are
tls-client's own descriptions with no captured twin (ten values of their own). A browser family keeps its ClientHello across several versions
and differs in the User-Agent and headers. One group — Chrome 119 to 131 and
Edge 119/120, the last Chromium hellos before the post-quantum key share —
shows a second JA4 spelling on some connections (`…1517…` beside `…1516…`):
its hello sits near 512 bytes, and the padding extension appears or not with
the random size of the ECH GREASE payload, exactly as in the browsers
themselves. The baselines list both. `list_profiles()` names them all.

**Derived profiles and partial marks.** `scripts/derive-current.py` writes the
presets for the browser versions that were current on 2026-09-26 and not yet
on this project's stand, as deltas on captured twins: `chrome-154-windows`,
`-macos` and `-linux` (Chrome 154 went stable on 2026-09-22; its hello is
153's, taken on trust), `edge-154-windows` (on the derived Chrome 154),
`opera-136-windows` and `-macos` (Opera 136 is built on Chromium 152, whose
capture it replays), `safari-27-ios` (a real iOS 27.0 Safari User-Agent on the
Safari 26 capture) and `safari-27-macos`; and since 2026-10-10 `chrome-155-macos`
and `-linux` (Chrome 155 was captured on Windows and its hello, frames and
header order are 153's); since 2026-10-29 `chrome-156-macos` and `-linux` on the
captured Chrome 156 (156.0.8078.73: 155's hello, frames, header sets and resources),
`chrome-156-android` on the same capture (Chrome 152 for Android, captured on a
Pixel 7, had sent Chrome 152 for Windows's hello, frames and header sets but for
the platform; Android's reduced User-Agent, `sec-ch-ua-mobile: ?1`, the 46 phones
on Chrome's Android 156 builds), `edge-156-windows` (on the
captured Chrome 156; Edge updates are switched off on the stand's machine) and
`opera-139-macos` (Opera 139 was captured on Windows: Chrome 155's hello to the
byte, which settles for one version what wreq-util claims for every Opera); and since
2026-11-03 `yandex-26.10-macos`, `-linux` and `-ios` (below); since 2026-11-06
`chrome-157-macos` and `-linux` on the captured Chrome 157 (157.0.8103.39: 156's
hello, frames, header sets, resources and cache behaviour); and since 2026-11-29
`chrome-158-macos` and `-linux` on the captured Chrome 158 (158.0.8127.88: 157's
hello, frames, header sets, resources and cache behaviour), `chrome-159-windows`,
`-macos`, `-android` and `-linux` on it (Linux 159 added on 2026-12-14), `edge-158-windows` on the same capture, and `opera-141-macos` (Opera 141
was captured on Windows: Chrome 158's hello, frames, header sets, resources and
cache to the byte); and since 2026-12-08, with no Mac or iPhone on the stand and
every User-Agent a real string seen in traffic (useragents.io), `firefox-155-macos`
to `firefox-161-macos` on the Windows captures of the same versions (NSS and
Gecko's HTTP/2 do not differ by platform; Firefox writes `Intel Mac OS X 10.15` on
every Mac), Safari 27 checked against curl-impersonate's Safari 27.0 signatures
for macOS and iOS (`safari-27-macos` and `safari-27.2-macos`: the captured Safari
26.0.1 with zstd added to Accept-Encoding; `safari-27-ios`: macOS Safari's hello,
which iOS 27 sends where iOS 26.0 sent its own, an Upgrade-Insecure-Requests after
Accept-Encoding, and an iOS 27 pool, `Version/27.0`, `27.0.1`, `27.2`), and
Chrome, Firefox and Edge on the iPhone — `crios-159-ios`, `fxios-162-ios`,
`edgios-158-ios` — on `safari-27-ios`. Their `source` block has kind
`derived` and names the published fact each rests on; like a transcription
they report `measured: False` and raise `transcribed_profile`, and a live
capture replaces each the day its browser is on the stand. A mark may also
cover a part only: the fourteen profiles whose SETTINGS are transcribed carry
`source.covers = ["http2.settings"]`, and a captured delta that brings its own
SETTINGS — Safari 16 and 17 stand on Safari 15.5 — is measured again. The
brand lists of 41 transcribed Edge, Opera and early Chrome profiles were
wrong in wreq-util (copied between versions, unterminated, a lost leading
space); `sec-ch-ua` is now computed as Chromium computes it
(`scripts/chromium_brands.py`), a rule every captured profile from Chromium 105
up confirms, and `tests/test_brands.py` checks the whole corpus against it.

**Transcribed profiles.** wreq-util describes each browser version as a tuple
of BoringSSL options and an HTTP/2 option set, versions inheriting each other's
tuple in its source; it carries no ClientHello, no frame capture and no hash.
`scripts/transcribe-wreq.py` reads those equivalence claims — "Chrome 145
uses the tuple of Chrome 142" — and, where the claimed twin is a version this
project captured, writes the new version as a delta on the captured profile:
the captured ClientHello, HTTP/2 frames and header sets, wreq-util's brand
list and accept-language, the family's User-Agent shape with the new version,
and a `source` block naming the project, the commit, the file and what
exactly was taken. Versions whose tuple matches nothing captured are left out
(Chrome 105, Firefox 109/117/128, Firefox private and Android, Chromium on
Android and iOS); four Safari versions stand on a captured one with a single
HTTP/2 setting changed, and say so. The mark is visible at every level:
`capabilities(name)["measured"]` is `False` and `["source"]` says where from,
`s.fingerprint().measured` and `.source` say the same, and `s.audit()` reports
`transcribed_profile` on every such session, whatever the mode. What the mark
means: nothing such a profile sends was seen on the wire by this project. The
hello is a real browser's, of the version wreq-util names as the twin; whether
the named version really sends it is wreq-util's claim — and some of its claims
contradict measurements here, which the profile's `note` spells out (Firefox
136–151 declared equal to 135, though the Firefox 155/156 captured here differ;
Safari 26.1–26.4 declared equal to 18.5, without the post-quantum key share
26.0 carries; every Opera declared to use Chromium 131's ALPS codepoint).
Captured profiles are never overwritten by the transcription: a version this
project has measured keeps its measurement.

**Transcribed from tls-client.** `bogdanfinn/tls-client` describes each client
as a uTLS `ClientHelloSpec` literal in Go — cipher suites, extensions with
their parameters — with its HTTP/2 SETTINGS, window increment, pseudo-header
order and priority. Some of them are clients no capture here covers: OkHttp 4
on the Android platform's TLS (Android 7 to 13; 7 to 9 offer TLS 1.2 only, 10
to 13 share one hello) and the TLS of a few shopping apps (Zalando, Nike, Mesh
and Confirmed on Android and iOS, MMS on iOS). `scripts/transcribe-tlsclient.py`
writes them field for field — `tls.cipher_suites` and `tls.extensions` in
tls-client's order — as deltas on the nearest captured client of the platform
for everything tls-client does not describe: `okhttp-5.5-conscrypt` on Android,
`safari-26-ios` on iOS. An app's own User-Agent and headers are not in
tls-client: the Android apps carry OkHttp's header set and the iOS ones
Safari's, and the caller sets the app's. Unlike wreq-util's, these hellos
replay no captured twin, so they were checked another way: tls-client's own
spec, built through its own uTLS fork, gives the same JA4, JA4_r, JA3N and
Akamai string as the profile, for all nineteen. Two quirks are kept as
tls-client has them, and the note says so: MeshAndroid's ALPS extension names
no protocol (`"alpn": []`), and ConfirmedAndroid2 pads every hello, empty
below 256 bytes (`"always": true` on `padding`). The twentieth,
`brave-1.88-windows` (Brave 1.88 is the release on Chromium 146), is tls-client's
Brave_146, whose hello and frames are Chrome 146's byte for byte — so it stands
on the captured `chrome-142-macos`, as `chrome-146-windows` does, with
chrome-146-windows's header set and the traits measured on Brave 1.98 below.

**Yandex Browser and Brave on the desktop.** `yandex-26.10-windows` (Yandex
26.10.3.771, Chromium 152.0.7977.771) and `brave-1.98-windows` (Brave 1.98.63,
Chromium 156.0.8078.80) were captured on the stand on 2026-11-03. Yandex sends
Chrome 152's hello to the byte, the 32 trust anchors included, its own brands
(`"YaBrowser";v="26.10"`, `"Yowser";v="2.5"`) and full version
(`26.10.3.771`), and `accept-language: ru,en;q=0.9`. On a machine with
CryptoPro CSP, Yandex adds the GOST suites to its hello (seen in a published
JA4 whose cipher hash only that set gives); the stand has no CryptoPro, so the
profile is the hello of the machines without it. Brave sends no trust anchors —
its JA4 is Chrome 150's and 151's —, `Sec-GPC: 1` after `Accept` on every
request, no `application/signed-exchange` in `Accept`, and an `Accept-Language`
reduced to the first language and its base with a weight from `;q=0.5` to
`;q=0.9` drawn per site and session (Brave's farbling): the session writes the
site's weight, so one site keeps one value and another site sees another. To
`Accept-CH` Brave answers six hints of the 21 — architecture, platform version,
model, bitness, WoW64 and the full version list with its builds zeroed
(`156.0.0.0`) — and nothing of the machine, the network or the preferences.
`brave-1.100-windows` (Brave 1.100.59 on Chromium 158, captured on 2026-11-29)
keeps all of that on Chrome 158's hello and frames and adds two hints:
`sec-ch-viewport-width` and `sec-ch-viewport-height`, eight in all, still
without the legacy `viewport-width`. It has no pool, so the viewport is the
stand machine's maximised window, 1920×969, as for Chrome's identities
(headless Brave reported its own 764×435). Its own cache run puts `Sec-GPC`
before `If-None-Match` on a revalidation; 1.98's slots came from Chrome 156's
run.

**Yandex on every system.** Yandex 26.10 has a pool everywhere it runs: on
Windows the five 64-bit releases (Yandex's installer puts the 64-bit build on
64-bit Windows; the capture measured `wow64 ?0`) on each of the seed's nine
machines, 45 identities; `yandex-26.10-macos` (84: every macOS version on the
machines of its CPU) and `yandex-26.10-linux` (4), both derived on the Windows
capture from real 26.10 strings seen in traffic (`Chrome/152.0.0.0
YaBrowser/26.10.0.0` on a Mac and on Linux); and `yandex-26.10-ios` (68),
derived on the captured Safari 26 for iOS, because Yandex on iPhone is WebKit.
A desktop identity varies the system and the machine, never the build:
Yandex writes its own build and brands into the hints, so they stay the
measured `26.10.3.771`. The iPhone string is Yandex's own — the real iOS
version in three parts (`iPhone OS 26_6_0`, where Safari freezes `18_7`),
`Version/26.0`, `YaBrowser/<build>.10 SA/3` — and the pool draws the iOS 26
version and one of the four 26.10 builds seen (`{full_version}` in the
template). Android has its 46 phones on the captured 26.8.

**Every browser on the iPhone is WebKit.** Chrome, Firefox, Edge and Yandex on
iOS run on WebKit and the system's network stack (App Store rule 2.5.6), so
their hello and frames are Safari's, and the library gives them Safari's
behaviour — cookies, preflight — whatever their name: a profile for iOS or
iPadOS takes its family from the Safari it stands on (from 0.40.1;
`yandex-26.10-ios` had Chromium's cookie policy before). The three apps are
named for their own User-Agent token. `crios-159-ios` writes the real iOS
version in three parts and the full build (`iPhone OS 27_2_1 … CriOS/159.0.8154.57`)
and draws them from the iOS 27 releases, 4 identities — its hello is iOS 27's;
`edgios-158-ios` the same with `Version/` the iOS major
(`EdgiOS/158.0.4370.61 Version/27.0`), 8 identities over its two builds; `fxios-162-ios` writes the frozen `18_7` as
Safari does and `FxiOS/162.0`, and has no pool. What each app adds to WebKit's
own headers is not known here.

What each family carries, resolved through inheritance:

| Family | Navigation set | Fetch set | HTTP/1.1 set | WebSocket | HTTP/3 |
|---|---|---|---|---|---|
| Chrome, Edge, Opera, Yandex, Brave, Samsung, Vivaldi and Android WebView | yes | measured | yes | yes | from 151: chrome-151-windows, chrome-152-windows, chrome-152-android, yandex-26.8-android captured, the rest on them |
| Firefox, Tor | yes | measured | yes | yes | no |
| Safari, and the iOS apps on it | yes | **derived** | yes | no | Safari 27 and the iPhone apps on it (0.40.1; the QUIC hello derived, section 12) |
| OkHttp, HTTPX, Go net/http, JDK HttpClient and the Android apps on OkHttp | yes | none — a library has no fetch | no | no | no |

`curlpro.capabilities(name)` answers all of this for one profile without
opening a session: the modes it carries, the protocols it can speak, its
devices, whether it answers `Accept-CH`, and whether its fetch set is derived.

**The Safari fetch set is the one derived thing in the corpus.** Eleven Safari
profiles had no fetch set, so `mode="fetch"` on them was refused and they could
not make an XHR at all — and a user reported Safari passing their anti-bot
about twice as often as any Chrome while being unusable for exactly that
reason. `scripts/gen-safari-fetch.py` writes one from the Fetch standard and
the profile's own navigation set: `accept: */*`, no `upgrade-insecure-requests`
or `sec-fetch-user`, `sec-fetch-mode: cors`, `sec-fetch-dest: empty`, slots for
`Origin`, `Referer` and the body's headers — and, for the 15.x profiles, no
`sec-fetch-*` at all, because WebKit shipped Fetch Metadata in Safari 16.4 and
inventing them would be a worse tell than the missing set was. The **set** is
solid; the **order** is a guess, and order is part of the fingerprint. So it is
marked: `capabilities()["derived_fetch"]` is true, and `audit()` raises
`derived_fetch_set` whenever such a set is actually in use. Replace it with a
capture the day a Mac or an iPhone is at hand.

**Mobile.** Chrome 152 through 160 for Android and `yandex-26.8-android` carry a pool of 46
real phones — exact `ro.product.model` strings from Google's Play device
catalogue, on plausible Android versions. `device="Pixel 8"` or
`device="random"` picks one for the session. The model travels in the
`sec-ch-ua-model` and `sec-ch-ua-platform-version` client hints, sent only after
the site asked with `Accept-CH` (and at once on `Critical-CH`), and — on both
profiles — in the User-Agent string, so the pool is 46 distinct strings. On
Yandex that is what the browser does. On Chrome it is a deliberate departure,
decided by the project's owner: a stock Chrome ≥110 sends the reduced
`Android 10; K` for every phone and discloses the model only in the hints, and
a defence that knows about the reduction can tell an unreduced string. Without
a device the profile goes out as captured, reduced string included. Your own
list goes in `devices=[{"name": ..., "model": ..., "platform_version": ...}]`.
A name not in the list is refused.

**Desktop identities.** Since 0.11 the Chromium desktops of 151–153, and of
154–156 since they came (`chrome-151…156-windows/macos/linux`), carry what varies between real users of
one browser version besides the phone: on Windows the release —
`sec-ch-ua-platform-version` is the UniversalApiContract version, `10.0.0` on
Windows 10 22H2, `14.0.0`/`15.0.0`/`19.0.0` on Windows 11 22H2/23H2/24H2 — the
exact build in `sec-ch-ua-full-version` and inside `-full-version-list`
(chromiumdash's stable releases), and whether the browser is a 32-bit process
(`sec-ch-ua-wow64`); on macOS the system version and the CPU
(`sec-ch-ua-arch: "arm"` on Apple silicon, `"x86"` on Intel); on Linux only
the build, because Chromium reports an empty platform version there. The same
profiles gained the `client_hints` section they lacked, measured on Chrome 153
/ Windows 10 (`docs/STAGE19-RESULTS.md`): the eleven hints in the navigation
order Chrome uses from the second page on, and the fetch order of the Pixel
capture. The iOS Safari profiles carry the iOS versions of their Safari line —
Safari 18 writes the version twice (`iPhone OS 18_1_1`, `Version/18.1.1`),
Safari 26 froze the OS token at `18_7` and writes the real version only in
`Version/26.0.1`, as real traffic shows — and the Firefox Linux profiles the
`Ubuntu; ` token some builds carry. `device="random"` draws one identity for
the session, as on Android, and `fingerprint().device` names it; without
`device=` the profile sends the capture machine's values (Windows 10 22H2,
build 153.0.8010.52, a 32-bit Chrome, on `chrome-153-windows`), elsewhere the
pool's first release on the newest build of the version (after 0.16.0; through
it, the first build — Chrome updates itself, so few users stay on that), and on
Safari and Firefox the captured string. The TLS
never moves. The seed is `scripts/identities.json`, every list with its source;
`scripts/gen-identities.py` writes the profiles and `--check` fails CI on
drift. `edge-153-windows` has no pool: Edge writes its own build next to
Chromium's in the list, and neither is known here without a real Edge on the
stand. The macOS Safari profiles have none either: the desktop string says
`10_15_7` on every Mac and Safari sends no hints, so in HTTP one Mac is every
other.

**The machine, the network and the preferences.** A site may ask for more
than the User-Agent hints, and a search engine does: Chrome answers
`Accept-CH` for `device-memory`/`sec-ch-device-memory` (the RAM, rounded to a
power of two, 2–32 GB on a desktop), `dpr`/`sec-ch-dpr`,
`viewport-width`/`sec-ch-viewport-width`/`sec-ch-viewport-height`, `rtt`,
`downlink` and `ect` (the network estimate), and
`sec-ch-prefers-color-scheme`, `-reduced-motion` and `-reduced-transparency`.
Since 0.20 a session answers all of them, measured on Chrome 155 and 156
(`docs/STAGE45-RESULTS.md`). In a navigation the browser process writes them
in one fixed sequence — the machine's and the network's before `sec-ch-ua`,
the preferences after the last User-Agent hint. `rtt` and `downlink` carry
Chromium's noise: the estimate times one of 21 multipliers from 0.90 to 1.10,
chosen per site by a salt drawn once per session (one for navigations, one for
a page's requests, as in the browser), then rounded to 50 ms and 50 kbps. The
values belong to the device: on a Windows desktop profile the default is the
capture machine — 16 GB, DPR 1, a maximized window's viewport of 1920×969, the
dark theme, rtt 100 ms and downlink 1.6 Mbps before the noise — and every
pooled identity names a machine of its own (`device_memory`, `dpr`,
`viewport`, `color_scheme` in `devices=`; `reduced_motion`,
`reduced_transparency`, `rtt`, `downlink`, `ect` too). Phones carry their own
screens — the scale factor and CSS size of each of the 46 (exact for twelve,
from Chromium DevTools and a public viewport table, the rest by the maker's
density for the panel), memory as Chromium reports it on Android (1–8) — and a
navigation on a phone reports the viewport scaled to 980 wide, as Chrome on
Android does; a Mac identity gets a Mac of its CPU. The network is Chromium's
own default for the machine's connection: Ethernet 90 ms / 1456 kbps, Wi-Fi
116 / 2658, 4G 137 / 1708.

**Hints to other origins and frames.** As in Chromium, only a top-level
navigation's `Accept-CH` and `Permissions-Policy` count — an API that answers
a fetch with `Accept-CH` switches nothing on. Every other request carries what
the top-level page's origin asked for, and to another origin only the hints
its `Permissions-Policy` delegates (`ch-ua-model=(self "https://cdn.example")`,
`ch-dpr=*`); the low-entropy three go everywhere. A frame gets its hints in
the navigation sequence. Checked against Chrome 156 with a delegating policy
(`capture/hints/chrome-156-policy.json`).

**A page's request, header for header.** What a page sends — fetch, XHR, an
image, a script, a stylesheet — Blink keeps in one hash map: the page's own
headers, the hints, the User-Agent. The network stack takes them in bucket
order, so the place of every one of them depends on the whole set: a hint the
site asked for, or a header of yours, moves its neighbours. Since 0.20 the
library computes that map for Chromium 129 and later — rapidhash over the
case-folded name, as Blink hashes it since 129, eight buckets doubling at half
load, triangular probing — and lays out every such request with it, your
headers included: `X-Api-Key` goes where Chrome puts it, between the hints,
rather than before the service tail. All 88 requests of the measurement, with
three different hint sets and headers of the page's own, came out in Chrome's
order; so do the stored fetch orders of all 161 Chromium profiles from 129 on.
An order of your own (`header_order=`) still wins. Subresources carry the
hints the page asked for too.

**What a pool holds.** `capabilities(name)["device_kind"]` and
`fingerprint().device_kind` say what the devices are: `"phone"` (a model and
its Android), `"desktop"` (a Windows or macOS release, a CPU and a Chrome
build), `"iphone"` (an iOS version) or `"distro"` (a Linux distribution
token), and `""` on a profile without a pool. Until 0.11 every pool was
phones, and code that read "has devices" as "is a phone" was right; 0.11
changed that without a word in the API (a field report), and this field is
the way to ask. The pools were refreshed on 2026-09-26: the Chrome 153 builds
released since, the Chrome 154 builds for its derived profiles, macOS 27.0,
and macOS versions in the three-part form Chromium sends (`15.7.0`, never
`15.7` — `user_agent_utils.cc` formats `%d.%d.%d`); Safari 26.0 on iOS
freezes the OS token at `18_6`, 26.0.1 and later at `18_7`.

**Inheritance.** A profile may name `based_on`; it then stores only its
differences. Chrome 110 over Chrome 98 is one line: extension shuffling on.
`Profile.from_file(path).derive("chrome-153-windows", headers={...}).register()`
makes a delta from Python; `register_profile()` takes a dict, a JSON string or
bytes. The schema is in `docs/PROFILE-SCHEMA.md`.

**Capturing a browser** is a Go command, not part of the wheel:
`go build ./cmd/curlpro`, then `curlpro capture -name firefox-155-windows`
brings up a stand, drives the installed browser, folds several samples into a
profile and gives a full profile the family's HTTP/1.1, fetch and WebSocket
sets. `validate`, `diff`, `collapse` and `list` are the other subcommands;
`docs/CAPTURE.md` has the method and its pitfalls.

## 12. Transports: HTTP/1.1, HTTP/2, HTTP/3, WebSocket

The server chooses between HTTP/1.1 and HTTP/2 through ALPN from the list the
profile offers; `force_http1` restricts the offer. Each transport has its own
header set from the profile: HTTP/1.1 adds `Host` and `Connection` and uses the
browser's letter case; Chrome sends no `priority` there and Firefox no `TE`.

HTTP/3 turns on the way a browser does — over TCP first, then QUIC after an
`Alt-Svc` header — or at once with `http3=True`; `protocol="h3"` forces it for
one request. The QUIC transport parameters, SETTINGS, the GREASE frame and the
header order come from the profile's `http3` section, verified against
`quic.browserleaks.com`. 75 profiles have the section (section 11): every
Chromium build from 151, and since 0.40.1 Safari 27 — `safari-27-macos`,
`safari-27.2-macos`, `safari-27-ios` and the iPhone apps on it.

**Safari 27's HTTP/3 is half measured.** curl-impersonate's Safari 27.0
signatures (2026-12-07) give its SETTINGS — `1:16383;7:100;GREASE`, no
`6` — the pseudo-headers `m,s,a,p` and the QUIC transport parameters in the
order sent: `9:8;14:64;15;1:300000;4:16777216;5:2097152;6:2097152;7:2097152`
on a Mac, the iPhone without the idle timeout and with Apple's `0xff080808:09`
last. The QUIC ClientHello is not in them: it is derived from Safari's TCP one
the way BoringSSL builds a QUIC hello from the same configuration — TLS 1.3
only, so the TLS 1.2 suites, `extended_master_secret`, `renegotiation_info`,
`ec_point_formats` and 1.2 itself drop out, the session ID is empty, ALPN is
`h3`, `quic_transport_parameters` sits after `supported_versions` (JA4
`q13d0311h3_55b375c5d22e_f2a83c8e78ae` on `quic.browserleaks.com`). The
Initial packet around it is framed as uquic's `firefox116` parrot frames it —
one CRYPTO frame, a 3-byte source connection ID, the datagram padded with
zeros — which is not Apple's measured framing either. Through `Alt-Svc` these
profiles move to QUIC as Safari does; `alt_svc=False` keeps them on TCP, all
of whose layers are measured.

WebSocket: `with s.websocket(url, headers=None, subprotocols=None, timeout=30.0,
max_message_size=0) as ws`. The handshake headers come from the profile's
`websocket` template — the set and order Chrome and Firefox send, including
`permessage-deflate`. `ws.send(str | bytes)` picks the frame type from the data,
`ws.recv()` returns `str` or `bytes`, `ws.ping()`, `ws.close(code=1000,
reason="")`, and `for message in ws` reads until the server closes
(`WebSocketClosed`). `timeout` is the silence limit on a read (code `timeout`,
the connection stays usable); `max_message_size` raises `ws_too_big`. Cleartext
`ws://` works too.

**How connections are spent.** A CDN sees connections before it sees a
header: how many TLS handshakes a page costs, which names share one, what is
kept apart. Since 0.13 the pool spends them as the profile's family does,
measured on the `-subres` stand:

| | Chromium (Chrome, Edge, Opera, Yandex…) | Firefox, Tor | Others |
|---|---|---|---|
| a burst of n first requests to a host | min(n, 4) handshakes race; the first HTTP/2 connection carries every request, the rest close before the preface | min(n, 6); the rest close after it, with GOAWAY | one per request, as before |
| another name on the same address | rides an HTTP/2 connection whose verified certificate covers it; a wildcard over a registry-controlled name (`*.com`, `*.localhost`) does not count | a connection of its own | a connection of its own |
| requests without credentials | connections of their own (privacy mode) | connections of their own, until an HTTP/2 connection of the other kind has been handed its second request — that one then serves both (0.41; one connection for both before) | shared |
| requests from pages of different sites | connections of their own, and a cross-site frame's document too | connections of their own (0.14); a frame's document rides the page's | shared |
| TLS session tickets | kept by top-level site (and frame) and by credentials kind: a connection resumes only a session of its own key (0.41) | the same, by top-level site and credentials kind (0.41) | one cache per session |

An HTTP/1.1 server still gets parallel connections: the first handshake says
what the server speaks, and the requests waiting on it open their own. A
failure reaches every request waiting on the burst at once; each keeps its own
`connect_timeout`. The partition keys come from `page` and `credentials`, so a
session that names neither keeps one pool per host, as before.

**The proxy is a hop with a fingerprint of its own.** A `socks5://` proxy
carries bytes and is invisible to the target. An `https://` proxy is a TLS
peer: it sees a ClientHello before it sees a CONNECT, and that hello reads as
plainly as the one the target gets. Sent by Go it says Go — the wrong JA4 in
front of every request, on the one hop a commercial proxy is most likely to be
logging. Since 0.17 the proxy gets the profile's hello instead, the same bytes
the target would see: measured on the stand, Go's
`t13i131000_f57a46bbacb6_f50d94e863eb` before and the session's own
`t13d1516h2_8daaf6152771_806a8c22fdea` after, with a test comparing the two for
equality on every run rather than eyeballing them.

That hello offers `h2` as the profile does, so a proxy may accept it — and then
the tunnel is an HTTP/2 `CONNECT` stream (RFC 9113 §8.5: `:method` and
`:authority`, no `:scheme` or `:path`) on a connection carrying the profile's
own SETTINGS. Nothing in the API moves; `https://host:port` is the address it
always was. Two details worth knowing: authentication costs nothing extra,
because the first CONNECT still goes without credentials and answers the 407
as a browser does, but the retry reuses the connection — a 407 ends a stream,
not a connection. And the tunnels share the connection, as Chrome's do: one
HTTP/2 connection per proxy, every tunnel a stream on it, closed after the
session's idle limit once the last tunnel has gone, and replaced if the proxy
dropped it while it idled. For a Chromium profile each tunnel's HEADERS carry
Chrome's own priority — weight 147, exclusive, depending on the tunnel opened
before it while that one lives — which is how Chrome chains the streams of one
priority; other families keep their profile's. An `http://` proxy, and an
`https://` one that does not offer `h2`, tunnel over HTTP/1.1 exactly as
before.

**A proxy you reach over HTTP/3.** `masque://host:port` is a proxy spoken to
over QUIC, and the one kind that carries HTTP/3 to the target as a browser
would (a SOCKS5 proxy can too, below).
Everything else about it is familiar: credentials in the URL, the same errors
with the same stages, `https://` and `socks5://` untouched beside it. What
changes is that one QUIC connection to the proxy carries every tunnel on it,
as streams rather than as sockets, with the profile's own QUIC spec, SETTINGS,
GREASE frame and pseudo-header order — nothing of Go reaches the proxy at all,
because there is no TCP underneath to leak.

Two shapes, chosen by what the target needs:

| the target | how it travels | RFC |
|---|---|---|
| TCP — HTTP/1.1, HTTP/2, WebSocket, anything over TLS | `CONNECT`, one stream, the bytes in its DATA frames | 9114 §4.4 |
| QUIC — HTTP/3 | `CONNECT-UDP`: extended `CONNECT` with `:protocol: connect-udp`, the target's datagrams as HTTP datagrams | 9298, 9297, 9220 |

So `Session("chrome-153-windows", proxy="masque://user:pw@host:443",
http3=True)` is an HTTP/3 request through a proxy, which an HTTP proxy
refuses outright — and refuses on purpose: a silent fall back to TCP would
publish the address the proxy was there to hide.

Two things to know before pointing it at a provider. The profile needs an
`http3` section, because the proxy is spoken to with it (75 profiles have one).
And a tunnel for QUIC has to be wider than what travels through it, so the
sizes are Chrome's own: the connection to the proxy uses 1350-byte packets —
Chrome's 1250 plus the hundred it adds for a session that carries proxy
traffic — and the connection to the target inside a flow is sized to what the
flow actually carries, as Chrome sizes it. The cost is Chrome's too: a path to
the proxy that cannot carry 1350-byte UDP payloads cannot carry the
connection. The proxy's own room cannot be seen from here, so a handshake that
opens a tunnel and then hears nothing names the two things that means — the
target does not answer QUIC, or the proxy cannot forward its packets back —
instead of reporting a dead network.

What the proxy sees is Chrome's too, checked against Chromium's source and on
the wire: a plain tunnel is `:method`, `:authority` (with the port), then
`user-agent` and the credentials, declared with priority `i`; `CONNECT-UDP`
puts `:scheme`, `:path` and `:protocol` before `:method`, sends
`capsule-protocol: ?1`, names the proxy without port 443, and declares no
priority.

**HTTP/3 through a SOCKS5 proxy.** A `socks5://` or `socks5h://` proxy that
relays UDP carries HTTP/3 asked for outright — `http3=True` or
`protocol="h3"`: the session asks it for a UDP association (RFC 1928, section 7),
with the same credentials as for a TCP tunnel, and sends the QUIC connection's
datagrams through the relay, one association per connection, the target named
in each datagram's header by its name — nothing is resolved here, as for
`CONNECT`. The association lives as long as the TCP connection that asked for
it. Many SOCKS5 proxies accept the request and relay nothing; one that refuses
it is named in the error (`does not relay UDP`), and one that relays nothing is
told apart from a dead target in the message. An `Alt-Svc` advertisement is
still not taken behind a SOCKS proxy: Chrome and Firefox there stay on TCP,
neither speaking UDP ASSOCIATE, so going to QUIC on a guess would be the
client's own idea.

### DNS, HTTPS records and ECH

A browser asks DNS for more than an address before it connects. Chrome (from
108, `kUseDnsHttpsSvcb`) and Firefox (from 133 at least,
`network.dns.native_https_query`, not on Windows 10) ask for the origin's HTTPS
record (RFC 9460) through the system's servers — plain DNS is enough — and act
on it. From 0.18 a session does the same, on a direct connection to a name:

- `alpn=h3` sends the first request to HTTP/3, with no Alt-Svc first (Chrome's
  DNS ALPN job); a failure is remembered with Alt-Svc's failures.

A guessed QUIC connection — from Alt-Svc or an HTTPS record — is raced against
TCP as Chrome races them (`HttpStreamFactory::JobController`): both are dialled,
and the request goes over whichever is up first. For Alt-Svc the TCP job is held
back while QUIC is known to work in the session — 1.5 times the origin's
handshake time, 300 ms when unknown, three seconds at most — and starts at once
before that; an HTTPS record's job holds nothing back. A QUIC connection that
loses stays and serves the next request; one that fails marks the upgrade
broken. Asked for outright — `http3=True`, `protocol="h3"` — HTTP/3 is not raced.
- `ech` encrypts the ClientHello (RFC 9849) on a Chromium or Firefox profile
  whose hello carries ECH. The outer hello names the configuration's public
  name, the inner one the site, and the inner hello is the browser's own
  (`scripts/patch-utls.py`). A Chromium profile's is BoringSSL's, measured
  against Chrome 155 and 156 on `cmd/echstand` field for field: GREASE and the
  TLS 1.3 suites, the real name, the inner marker, `supported_versions` with
  GREASE and TLS 1.3 alone, every other TLS 1.3 extension compressed in the
  outer's order between two GREASE ones, nothing of TLS 1.2. A Firefox
  profile's is NSS's, measured against Firefox 159 the same way
  (`scripts/ff-echstand.py`): every cipher suite of the outer, the inner marker
  first, then the real name and `supported_versions` with TLS 1.3 alone, then
  the rest compressed in the outer's order, nothing of TLS 1.2. Both pad the
  name to `maximum_name_length` and the whole to a multiple of 32. A server that
  rejects it with retry configurations gets one more connection with them, or
  without ECH when it sends none, as the browsers do.
- A network that drops ECH — Russia's does it to every Cloudflare site, by the
  public name `cloudflare-ech.com` — closes or resets the connection under the
  hello, or holds it unanswered. Chrome fails there; a session connects once
  more without ECH, as 0.17 did, after at most 3 seconds — over QUIC too, where
  the public name is marked only when the attempt without ECH comes up, so
  that UDP blocked altogether is not taken for ECH dropped — and for ten minutes
  the process's connections to that public name skip ECH, HTTP/3 allowed again
  — every session's, since ECH is tried only on a direct connection and they
  all share it. `dns="off"` skips the attempt from the start.
- The record is read by Chrome's rules (`dns_response_result_extractor.cc`):
  AliasMode records are not followed, a record must point at the host — on
  another port, `_PORT._https.host` with the host as an explicit target — its
  `port` must be the request's, and `http/1.1` joins its ALPN unless
  `no-default-alpn` says otherwise.

Nothing is asked behind a proxy — the proxy resolves — nor for an address,
`localhost` or a name pinned with `resolve=`. `dns=` picks the servers: the
system's (the default), `"off"`, a list of servers, or DoH (`"https://…"`),
whose requests are the browser's own, measured on `cmd/echstand`. Both put
the query in the same form — ID 0, an OPT record offering 4096 bytes, EDNS
padding to a multiple of 128 — Firefox with an EDNS Client Subnet option of no
address before the padding. Chrome sends it as a POST with
`accept`/`content-type: application/dns-message`, `accept-language: *`,
`user-agent: Chrome`, `accept-encoding: identity`, `priority: u=4, i` (its net
log); Firefox as a GET with `?dns=`, anonymous — `accept:
application/dns-message`, an empty `accept-encoding`, `pragma` and
`cache-control: no-cache`, `te: trailers`, no User-Agent (MOZ_LOG).

HTTP/3 carries ECH as TCP does: the QUIC ClientHello to an origin that
publishes a configuration is encrypted, with BoringSSL's inner hello, and an
HTTPS record naming h3 takes such an origin to HTTP/3 like any other (until
0.19 it was kept on TCP). Measured against Chrome 156 on `cmd/echstand -quic`:
the same inner hello field for field — the three TLS 1.3 suites, TLS 1.3 alone,
the twelve extensions, the name and the inner marker uncompressed in the outer's
order and every other one compressed, `supported_versions` included, since a
QUIC hello requires TLS 1.3 already (BoringSSL compresses it then). A rejection
with retry configurations is retried once, as on TCP.

A connection that resumes does it inside ECH, as Chrome's does: the outer
hello carries no `pre_shared_key`, the inner one carries it last, its binder
computed over the inner hello as the server rebuilds it. Chrome 156 and
`chrome-156-windows` on `cmd/echstand -close`, the resumed connection: payload
304, padding 21, the same extensions in the same places.

Not reproduced yet: resumption inside ECH for a Firefox profile — NSS puts a
stand-in PSK in the outer hello, and such a connection makes a full handshake
here; Firefox's handling of an HTTPS record, which is read by Chrome's rules.

## 13. Streaming, uploads, async

```python
with s.stream("GET", url) as r:                 # the same arguments as request()
    for chunk in r.iter_content(64 * 1024):
        out.write(chunk)
    for line in r.iter_lines():                 # NDJSON and the like
        ...
```

A stream holds its connection until closed, hence `with`. `r.read()` collects
the rest and is bounded by `max_response_size` when one was given;
`iter_content()` is not, on purpose. On `AsyncSession` a chunk read or a
WebSocket receive cancelled by `asyncio.wait_for` keeps running and hands its
data to the next call — an idle timeout used to lose it — and a stream or
socket nobody closed is closed when collected. Closing with the body unread drops the connection rather than draining
it. Uploads stream with `body_file=path`.

`AsyncSession` takes the same arguments as `Session` and offers the same
methods as coroutines: `await s.get(...)`, `async with s.stream(...) as r:
async for chunk in r.iter_content()`, `async with s.websocket(url) as ws`. A
request is a goroutine on the native side; the process keeps one thread and the
event loop never blocks. A cancelled task cancels the request natively.
`s.cookies`, `s.headers` and the hooks are the sync session's.
`await s.load_page(url)` is section 7's page load, its resources as tasks
started in the markup's order.

Threads work on any build: every native call releases the GIL. On a
free-threaded interpreter (3.14t) the package — ctypes and pure Python, no
extension module — leaves the GIL off, so parsing responses in threads runs in
parallel too and scales over the cores without processes;
`python scripts/ft-scaling.py` prints how far on your machine (x4.2 over
eight threads on 3.14t where 3.14 gives x1.0, on a sixteen-core desktop). CI runs the
suite on 3.14t with the GIL off, and a first start from many threads at once
loads the bundled profiles once (before 0.13 the losers of that race opened
their sessions against an empty registry, GIL or not).

A thread costs far more on 3.14t, and that is the interpreter's, not the
package's: 128 plain Python threads, without curlpro, committed 3.8 GB on
3.14t on Windows and 42 MB on 3.14 — some 30 MB a thread. A thread per
request is the design to avoid there; an `AsyncSession` runs any number of
requests on one helper thread. That thread no longer dies of an exception —
on a machine near its commit limit it met `MemoryError`, and every request
already waiting on it waited for ever; since 0.15 it keeps going and hands
each result on.

## 14. Fingerprint, audit and personas

`s.fingerprint(url="https://example.com/")` computes, without sending anything,
what a server would see:

| Field | Meaning |
|---|---|
| `ja4`, `ja4_r` | JA4 and its readable form — stable across connections and domains; the value to compare |
| `ja3n`, `ja3`, `ja3_text` | JA3 with sorted extensions (stable), and plain JA3, which **moves** between connections on Chrome ≥110 because the extensions are shuffled |
| `akamai` | the HTTP/2 fingerprint: SETTINGS, window update, priority, pseudo-header order |
| `http2_frames`, `first_stream` | the HTTP/2 connection's opening frame by frame — SETTINGS, WINDOW_UPDATE, any PRIORITY frames, and the HEADERS frame of the same GET with its stream, flags and priority (0.41) — and that stream alone: 1 for Chromium and Safari, 3 for Firefox and okhttp. The Akamai string does not carry it |
| `ciphers`, `extensions`, `curves`, `sigalgs`, `alpn` | the raw lists, GREASE-free, in send order |
| `headers`, `headers_http1` | the header names an ordinary GET would send, over HTTP/2 and over HTTP/1.1 |
| `ja4h`, `ja4h_http1`, `ja4h_available` | the request fingerprint; empty with `ja4h_available == False` in a build made with `-tags nofoxio` |
| `user_agent`, `profile` | the string that would go out, and the profile name |
| `to_dict()["mode"]`, `["modes_used"]`, `["derived_fetch"]` | the header set the preview was built with; the sets requests have actually gone out with; whether the fetch set is derived (section 11) |
| `client_hello` | the marshalled ClientHello as bytes; `len()` answers whether it fits one TCP segment |
| `to_dict()`, `diff(other)`, `==` | everything as data; a field-by-field difference (extensions compared as sets, `ja3` and `client_hello` excluded; `http2_frames` included from 0.41) |

All 416 profiles have curlPro traffic samples in `reference/baselines`.
Validation compares JA4, JA3N and the Akamai string where available. The session's own
options count — `force_http1` and `post_quantum=False` change the hello, and
the fingerprint shows the hello that session sends.

`s.audit()` looks for contradictions inside the identity — the reason a correct
fingerprint still gets caught. Each `Finding` has `code`, `level` (`high`,
`medium`, `low`), `what`, `why`, `fix`. The checks are conservative; a stock
profile is silent except a phone profile with no device chosen:

| Code | Level | Fires when |
|---|---|---|
| `tor_language` | high | a Tor profile sends any `accept-language` but `en-US,en;q=0.5` |
| `ua_version` | high | the User-Agent's version disagrees with the profile's (Chrome, Edge, Firefox) |
| `ua_family` | high / medium | the User-Agent is another browser's, or names no browser at all |
| `platform` | high | `sec-ch-ua-platform` disagrees with the User-Agent |
| `mobile_no_device` | medium | a profile with a device list and no device chosen |
| `navigation_headers_on_fetch` | high | `sec-fetch-user` or `upgrade-insecure-requests` beside fetch metadata that says fetch |
| `accept_encoding` | medium | an `accept-encoding` that is not the profile's, or none at all |
| `no_user_agent` | high | no User-Agent at all — the shape `default_headers=False` leaves behind |
| `referer_site` | high | a Referer that disagrees with the fetch metadata or the Origin beside it: a hand-written Referer next to `sec-fetch-site: none`, a Referer from another origin under `same-origin`, or Origin and Referer naming two pages |
| `transcribed_profile` | medium | the profile is transcribed from another project's description (section 11): nothing it sends was seen on the wire here. Fires whatever the mode; `capabilities(name)["measured"]` tells the same without a session |
| `derived_fetch_set` | medium | the session is sending Safari's derived fetch set, whose order was not measured (section 11) — judged by the sets its requests actually went out with, not only the mode it was built with; `s.audit(mode="fetch")` asks before any went out |

`Persona` binds one identity — profile, proxy, device, headers (removals
included), cookies, free-form `notes` — to one JSON file:

```python
p = curlpro.Persona.new("chrome-152-windows", proxy="socks5h://user:pw@host:1080",
                        headers={"Accept-Language": "de-DE,de;q=0.9"})
p.save("accounts/user42.json")

p = curlpro.Persona.load("accounts/user42.json")
with p.session(timeout=20) as s:       # overrides go to Session; cookies restored
    s.get("https://example.com/")     # captured on exit, even if the block raises
p.save()                              # atomic write; a truncated file is refused on load
```

`s.headers_for(...)` reports HTTP/1.1 names in the wire's case — `Host`,
`User-Agent`, `sec-ch-ua` as the profile spells them — and takes that form by
itself for an `http://` URL, where there is no other transport; over `https://`
the default preview is the HTTP/2 form, `protocol="http1"` asks for the other.

`p.open()` returns a plain session, `p.capture(s)` takes a session's cookies
back without closing it, `p.fingerprint()` and `p.audit()` work without a
network, `load_all(directory)` iterates a folder of personas. A persona rotates
nothing: which identity to use and when to retire it is the caller's policy.

## 15. What not to reimplement

An assistant asked to add any of these to code that already uses curlPro
should reach for the existing feature instead. Each line names it:

- **Decompression** of `gzip`, `deflate`, `br`, `zstd`, stacked in any order — `r.content` is already decoded.
- **Charset detection** — `r.text` and `r.encoding` follow the browser's order: header, BOM, document.
- **Redirects** with a history and the https→http refusal — `allow_redirects`, `r.history`, `r.url`.
- **Retries** with exponential backoff, `Retry-After` and idempotency — `retries=`, `retry_statuses=`, `retry_methods=`.
- **Cookie persistence**, `cookies.txt`, rollback — `s.cookies.save/load_file`, `transaction()`, `rollback_cookies=`.
- **Header order and case** — the profile, plus `header_order=[..., ...]` for edits; never build header lists by hand.
- **Removing a header** — `None`, not `default_headers=False`.
- **Fetch versus navigation sets** — `mode`, chosen automatically.
- **Referer, Origin and sec-fetch-site for a request from a page** — `page=` on the session or the request, never a hand-written `Referer`.
- **Client hints, phone models and desktop identities** — `device=`, `devices=`, already answering `Accept-CH` and `Critical-CH`.
- **Proxies** with environment variables, SOCKS5 with remote DNS, CONNECT authentication — `proxy=`, `trust_env`.
- **HTTP/3** with `Alt-Svc` and fallback — on by default where the profile has the section.
- **WebSocket** with the browser's handshake and `permessage-deflate` — `s.websocket()`.
- **Streaming** downloads and uploads — `s.stream()`, `body_file=`.
- **Response validation** — `Expect(...)` instead of hand-written `if` chains.
- **Identity files** — `Persona`, not an ad-hoc JSON of proxy plus cookies.
- **Fingerprint checks** — `s.fingerprint()` and `s.audit()` offline, not a call to an oracle.
- **Seeing the outgoing headers** — `s.headers_for(method, url, mode=..., page=...)`, not an echo server of your own.
- **The CORS preflight** — sent, checked and cached by the library before every non-simple cross-origin fetch from a page; `s.preflight_for(...)` shows it. Never an `s.options()` with the custom headers on it.
- **Which cookies a cross-origin request carries** — `credentials=` and the SameSite rules, applied from `page=`; never a hand-filtered `Cookie` header.
- **Telling a dead proxy from a refused tunnel from a 407** — `ProxyError.stage` and `.status`, `ProxyAuthError`; never a substring of the message.
- **Asking whether a profile can do something** — `curlpro.capabilities(name)`, not a probe request and a substring in the error text.
- **Choosing profiles to rotate through** — `list_profiles(measured=True)`; a transcribed profile (`capabilities(name)["measured"] == False`) is another project's claim, and the audit says so.
- **Telling a permanent failure from a passing one** — `except curlpro.PermanentError`, not a match on the message.
- **Reading a profile's data** — `curlpro.get_profile(name).data`, not the JSON inside `site-packages`.
- **A `requests` shim** — `import curlpro.requests as requests` exists; unsupported arguments raise instead of being ignored.
- **A new browser version** — a profile delta or `register_profile()`, not a library change.

## 16. Checked claims: what was false, what is true

Everything in this guide was verified against the code, the profiles and the
test suite on 2026-09-16. The audit of the older documents found these
statements wrong, and they were corrected in the same release:

- The README said the project documentation was written in Russian with the
  English file as a counterpart. False since 2026-09-08: English is the original
  and `README.ru.md` is the twin; a test keeps the two in step by structure.
- The README's list of error codes lacked `too_large` and `proxy_closed`,
  which the native side has raised since 0.3 and 0.5.2 respectively.
- The README's licence paragraph called fhttp MIT; it is BSD-3-Clause, as
  `NOTICE` says.
- `ARCHITECTURE.md` named 0.4.2 as the current release.
- `curlpro.request(method, url)` was documented by shape but not exported;
  it is now.

Facts that are easy to doubt and are true:

- Chrome ≥110 shuffles its TLS extensions per connection, so `ja3` moves while
  `ja4` and `ja3n` stay. That is correct behaviour, not a defect.
- A modern browser's ClientHello is ~1.9 KB because of the post-quantum key
  share and spans two TCP segments. The profiles reproduce that, and
  `post_quantum=False` is the knob to test paths that dislike it.
- Firefox 155 sends three key shares (X25519MLKEM768, x25519, secp256r1); the
  profile replays the raw hello captured from a live browser.
- The HTTP/2 SETTINGS of 14 corpus profiles were empty until 0.12 — their
  signatures recorded no SETTINGS frame — and are now wreq-util's, marked
  with `source.covers`; the baselines were re-recorded against browserleaks.
- 41 transcribed brand lists were wrong in wreq-util; `sec-ch-ua` is computed
  as Chromium computes it, and every capture from Chromium 105 up agrees.
- 238 profiles are transcribed from wreq-util, and each says so (section 11):
  the transcription never builds a hello of its own, only points a version
  at a captured twin the source names. It is the first data in the corpus
  that this project did not see on the wire, and `list_profiles(measured=True)`
  is the list without it.
- 20 more are transcribed from tls-client (section 11), and nineteen of them
  do build a hello of their own: OkHttp 4 on Android 7 to 13 and the apps'
  TLS are tls-client's specs field for field, with no captured twin — checked
  against tls-client's own build of the same spec, not against a wire. The
  apps' headers are not in tls-client: the session must set the app's
  User-Agent and headers itself.
- Four profiles are derived from live Windows captures rather than captured
  themselves: `edge-153-windows` is `chrome-153-windows` with Edge's User-Agent
  and brand list, and `chrome-151-macos`, `chrome-152-macos`, `chrome-153-macos`
  are the Windows captures with macOS in the User-Agent and
  `sec-ch-ua-platform`. The evidence for the derivation: in every Chrome/Edge
  pair and every Linux/macOS pair the corpus holds (Chrome 98 to 120) the
  JA3N, the Akamai string and the header order are identical, and only the
  User-Agent and the brand list differ — the ClientHello and HTTP/2 come from
  BoringSSL and the Chromium network stack, not from the OS or the shell. Edge
  153 is installed on the capture machine but its headless mode never reached
  the stand (three runs, no sample), so the delta is data, not a capture, and a
  live run replaces it. Each derived profile has a baseline in
  `reference/baselines` that only proves the replay is consistent, not that
  the browser sends it.
- Chrome 153 adds a TLS extension uTLS does not know — `0xca34`, the
  trust-anchor identifiers draft, 186 bytes — beside Chrome 152's set; the
  profile replays it as raw bytes (`allow_blunt_mimicry`). JA4 is unchanged
  from 152 (the extension set is the same as far as JA4 counts), JA3N moves.
  Captured live on 2026-09-22, five samples, HTTP/2 identical to 152.
- Two things a replayed Chrome capture got wrong, found on 2026-10-14 by
  reading Chrome 155.0.8059.40 off a bare socket against `chrome-155-windows`.
  The trust_anchors list (`0xca34`): Chrome's root store has 28 identifiers
  from 153 where 152 had 32, and Chromium never moves them between the
  connections of a process — an order drawn per process up to 153 (the list
  sat in an `absl::flat_hash_set`; a session draws one now,
  `trust_anchors_order: "per_process"`, corrected after 0.17.1), sorted bytewise
  from 154 (942bda4) — while every profile
  from 153 inherited 152's 32 and drew a new order per connection, 206 bytes
  where Chrome sends 186. And GREASE ECH: BoringSSL draws its payload from four
  lengths on every connection (the extension is 186, 218, 250 or 282 bytes), but
  a capture replayed from raw bytes kept the one length it caught, so
  `chrome-151` and every later Chrome, Chrome 152 for Android, Edge 153/154 and
  Opera 136 sent one length on every connection. Both are fixed; the default
  profile now matches Chrome 155 field for field, the random parts drawn from
  the same sets. Firefox keeps its captured ECH length: NSS pads to a fixed size.
- The HTTP/2 HEADERS frame's priority was Chrome's on the Firefox profiles
  from 155 — weight 256, exclusive — and one weight for every request on the
  rest (reported 2026-12-07: an anti-bot let a live Firefox 160 through and
  turned every Firefox profile away). No stand had recorded the block, and
  the profiles that named none took fhttp's default. Measured on the stand
  since: Firefox weighs a request by its loader — 42 a document, 22 a fetch,
  12 an image, 32 a font — never exclusive, from the root; Chrome by the
  urgency of its `priority` header — 256, 220, 183, 147, 110 for u=0 to u=4 —
  exclusive. Both are profile data (`http2.stream_weights`,
  `stream_weight_urgency`) from 0.40, held to the captures request by
  request. The same anti-bot passed `firefox-155`, `157` and `160` with them
  and refused them without. It still refuses the Firefox profiles before 151:
  their hello (seventeen ciphers, 0xc009 and 0xc00a among them) is turned away
  under any User-Agent, and 151's sixteen pass under 150's — the hello of
  those versions, not a fault of the profiles. So are the Chrome profiles
  before 131 and Chrome 131 for Android: no ML-KEM in the hello (X25519
  alone to 123, the Kyber draft 124–130), refused under any User-Agent;
  `post_quantum="mlkem"` (0.40) lets every one of them through, at the price
  of a hello the version never sent, which the audit names.
- The Firefox profiles opened HTTP/2 on stream 1; Firefox opens on stream 3
  (reported 2026-12-08: the same anti-bot refused all 56 on the first request
  and let a live Firefox 159 through). Gecko's `Http2Session` starts its
  count at 3 — stream 1 is kept for an HTTP/1.1 Upgrade it never makes — and
  so does okhttp's `Http2Connection`; Chromium and Safari start at 1. The
  number is in no fingerprint string: JA3, JA4 and the Akamai string of the
  profile equalled the browser's, and `audit()` was empty. From 0.41 it is
  profile data (`http2.first_stream_id`), `fingerprint().http2_frames` lists
  the connection's opening whole and `diff()` compares it, `hcapture`
  records a browser's (`h2_stream`, `h2_opening`), and every profile's
  preview is held to the bytes a server received. Measured on Firefox
  159.0.1 and 161.0.1 and Chrome 158; the anti-bot passed `firefox-159` and
  `161` with the stream and refused 159 without it. okhttp's two — stream 3,
  and a HEADERS frame with no priority block where its profiles had sent
  256, exclusive — are read from its source, not measured.
- Firefox's hello for a retry has no `compress_certificate`: a request it
  sends again after the connection it went out on died is on a socket flagged
  IS_RETRY, for which no certificate compression is set (16 extensions where
  the first hello has 17; measured with `hcapture -close` on Firefox 159.0.1,
  2026-12-08). The profiles do the same from 0.41
  (`tls.retry_omits_cert_compression`) on the resend after a reused
  connection died. Firefox also forgets the server's TLS tickets before the
  retry — `nsHttpTransaction::Restart` evicts every token of the peer, seen
  in its own log — so the retry is a full handshake, and the Firefox profiles
  forget them too; the next connection resumes from the retry's ticket.
- A request without credentials resumed a TLS session a browser keeps apart.
  The session held one ticket cache; Chromium keys its own by the top-level
  site and the privacy mode, Firefox by the partition key and `anon:` — so
  the first fetch with `credentials: "omit"` to a host, a CORS preflight, or
  the first request to a host from a page of another site is a full
  handshake in both, whatever tickets the host has issued (measured with
  `hcapture -origins -close` on Firefox 161.0.1 and without `-close` on
  Chrome 158, 2026-12-08). From 0.41 the cache is kept by those keys.
  Firefox's connections are keyed by credentials too: a request with no
  connection of its own kind rides an HTTP/2 connection of the other kind
  only once that one has been handed a request after it came up — its
  second request — and opens its own otherwise. The Firefox profiles kept
  both kinds on one connection from 0.13: on the stand, where a connection
  to localhost is up before the request reaches it, one request is enough,
  and that was read as the rule. Firefox's own log against a real host
  showed the difference, and the first preflighted request of a session now
  costs Firefox's two connections — the preflight's and the request's.
- JPEG XL entered `Accept` in both browsers in October 2026, measured on the
  stand on 2026-10-26. Chrome 155 turned `kJXLImageFormat` on by default:
  `image/jxl` leads the Accept of every navigation, frame and image
  (`image/jxl,image/avif,…`). Firefox 158 puts it after AVIF in every image
  Accept (`image/avif,image/jxl,…`) and leaves documents alone; its ClientHello
  is 157's. `chrome-155-windows` and `firefox-158-windows` carry their own
  resources section now, and the derived Chrome 155 and 156 for macOS and Linux
  stand on the captured Chrome 155 with their own platform, where they stood on
  the 153 twins and sent 153's Accept.
- Firefox 156 dropped the two FFDHE groups (ffdhe2048, ffdhe3072) from
  `supported_groups`: five groups instead of seven, a hello four bytes shorter,
  the same JA4 (which hashes no groups) and a different JA3N. Captured live on
  2026-09-21, five samples; everything else — HTTP/2 settings, header sets —
  matched Firefox 155 and is inherited from it.
- Firefox offers fewer ciphers since 151, by its own defaults (StaticPrefList.yaml
  at each `FIREFOX_N_0_RELEASE` tag): `0xc009` (ECDHE-ECDSA-AES128-SHA) went off
  in 151, `0xc00a` (ECDHE-ECDSA-AES256-SHA) in 154. From 154 it offers Chrome's
  fifteen ciphers, so JA4's sorted cipher hash is Chrome's (`8daaf6152771`)
  while the order on the wire stays Gecko's — `0x1301, 0x1303, 0x1302` — and
  the extension part of JA4 stays Firefox's (`3cbfd9057e0d` from 135 to 157).
  That is not a hello no browser sends: Firefox 157.0.1 sent exactly it to a
  bare socket, field for field with `firefox-157-windows`, record length
  included (2026-10-14, after a report that took it for one). The same reading
  found the real fault: the transcribed `firefox-151-*` carried 150's seventeen
  ciphers, as wreq-util declares; they now send 151's sixteen and say so in
  their `source` note. `tests/test_firefox_defaults.py` holds every desktop
  Firefox profile to its release's defaults — ciphers and FFDHE groups.
- postman-echo.com sits behind Cloudflare, which rewrites `Accept-Encoding` to
  `gzip, br` before the origin echoes it. Judge headers on a raw stand
  (`python/tests/rawserver.py`), not on a public echo.
- Adding any custom header switches the request to the fetch set in `auto`
  mode. That is what a browser does; `mode="navigate"` says otherwise.
- `timeout` caps the whole request, not the silence between bytes as in
  `requests`. A value carried over is safe: stricter, not looser.
- A plain `fetch()` sends no cookies to another origin, even one of the same
  site; `credentials: "include"` sends across sites only `SameSite=None` in
  Chrome and nothing at all in Firefox. Chrome's unattributed cookie rides a
  cross-site POST for two minutes after it was set and not afterwards.
  Measured, and reproduced by the cookie rules of section 10.
- After a cross-origin redirect a fetch's `Origin` is `null` only when the
  first hop was already cross-origin to the page; from the page's own origin
  it keeps the page's origin. Chrome alone nulls a navigation's POST after any
  cross-origin hop; Firefox follows the standard.
- A resumed connection's ClientHello is not the first one: it carries
  `pre_shared_key` last, and Firefox drops `session_ticket` from it. Measured
  on both browsers and reproduced; neither browser offers early data on a
  resumed TCP connection, not even to a server that supports 0-RTT.

## 17. API index

| Name | Kind | One line |
|---|---|---|
| `Session` | class | one profile, reused connections, memory and policy |
| `AsyncSession` | class | the same over asyncio, native concurrency |
| `Response`, `Redirect`, `Preflight` | class | a response; one hop of a redirect chain; a CORS preflight that preceded it |
| `StreamResponse`, `AsyncStreamResponse` | class | a body read in chunks |
| `WebSocket`, `AsyncWebSocket` | class | an open WebSocket |
| `Cookies`, `Cookie` | class | the jar and one record |
| `Expect`, `ExpectationFailed` | class | a response expectation and its failure |
| `Fingerprint` | class | what a server sees, computed offline |
| `Finding`, `audit(target)` | class, function | one contradiction; the check over a session or persona |
| `Persona`, `load_all(dir)` | class, function | an identity between runs; a folder of them |
| `Profile` | class | a profile as an object: `from_file`, `derive`, `register`, `save` |
| `load_profiles(dir)`, `register_profile(x)`, `list_profiles()`, `ensure_loaded()` | function | profile management |
| `update_profiles(url=None)`, `load_profile_bundle(path)` | function | the signed profile bundle published between releases: fetch, verify, load, keep |
| `capabilities(name)`, `get_profile(name)`, `library_version()` | function | what a profile can do (`measured` and `source` included), a profile as data, the native library's own version |
| `list_profiles(measured=None)` | function | every profile; `True` the captured ones only, `False` the transcribed ones |
| `s.headers_for(method, url, ...)` | method | the headers a request would carry, without sending it |
| `s.preflight_for(method, url, ...)` | method | the CORS preflight a request would be preceded by, or `None` |
| `s.load_page(url, ...)` | method | a document and the resources its markup names, as a browser loads them (section 7) |
| `s.cache_info()`, `s.clear_cache()` | method | what the session's cache holds and how it served; empty it, on disk too (section 7) |
| `Challenge`, `ChallengeError` | class, exception | an anti-bot's challenge or block as recognised; the failure to get past one (section 9) |
| `Identity` | class | a visitor's country, time zone and languages; `lookup(proxy)`, `for_country(code)` (section 9) |
| `s.browser(url, ...)` | method | the session opened in its browser, and the browser's cookies back into it (section 9) |
| `BrowserSolver`, `Solution`, `SolveRequest`, `solvers` | class, module | the solver in the package and a solver's protocol (section 9) |
| `CacheInfo` | type | what `cache_info()` returns: `enabled`, `dir`, `entries`, `bytes`, `max_bytes`, `hits`, `revalidated`, `misses`, `stored` |
| `Page`, `PageResource` | class | a loaded page: `document`, `resources`, `failed`; one resource with `kind`, `response`, `error` |
| `page` | module | `discover(html, base)`: what a page load would ask for, without asking |
| `request`, `get`, `post`, `put`, `patch`, `delete`, `head`, `options` | function | one request in its own session; `impersonate=` picks the profile |
| `CurlProError`, `Timeout`, `HTTPError`, `WebSocketClosed` | exception | the hierarchy; `.code` on all; declared in the public `errors` module |
| `errors` | module | the exception classes, importable from here or from `curlpro` |
| `Headers` | class | the response headers: a `dict[str, list[str]]` looked up by any case, with `.first(name)` and `.get_list(name)`; a value equals and prints as its joined string |
| `RequestKwargs` | type | the keyword arguments of the request verbs, for `Unpack` in a wrapper's signature |
| `DEFAULT_MAX_RESPONSE_SIZE` | constant | 100 MiB: the body limit of a buffered response when `max_response_size` is not given |
| `PermanentError`, `ProfileCapabilityError`, `ConfigurationError` | exception | failures a retry cannot fix (section 9) |
| `ProxyError`, `ProxyAuthError`, `CORSError` | exception | the proxy failed, with `.stage` and `.status`; the permanent 407; a refused CORS preflight with its answer |
| `curlpro.requests` | module | the `requests`-shaped face: `get`, `Session`, `status_code`, the same exceptions |

## 18. Where things live

For research in the repository:

| Path | Holds |
|---|---|
| `python/curlpro/session.py` | `Session`, `Response`, the request frame, hooks, module-level functions |
| `python/curlpro/aio.py`, `stream.py`, `websocket.py` | async, streaming, WebSocket |
| `python/curlpro/cookies.py`, `persona.py`, `headers.py` | the jar, personas, the session header mapping |
| `python/curlpro/fingerprint.py`, `audit.py`, `expect.py`, `encoding.py` | fingerprint, audit checks, expectations, charset detection |
| `python/curlpro/requests.py`, `proxies.py`, `timeouts.py`, `profiles.py`, `_ffi.py` | the compat layer, environment proxies, timeout parsing, profile loading, the native binding and ABI check |
| `python/curlpro/page.py` | the page load: what the markup names, the fonts a stylesheet declares |
| `python/curlpro/challenge.py`, `solvers.py`, `identity.py`, `browser/` | anti-bot recognition, the solver contract and `BrowserSolver`, the identity, the Chrome driver — described in `docs/ANTIBOT.md` |
| `python/curlpro/errors.py`, `_headers.py`, `_kwargs.py` | the exceptions, the response header mapping, the typed keyword arguments |
| `scripts/derive-current.py`, `chromium_brands.py`, `check-typing.py` | the derived presets, Chromium's brand algorithm, the mypy check of the typed verbs |
| `internal/client/` | the Go client: header assembly (`headers.go`, `mode.go`, `resource.go`), dialling and TLS (`client.go`, `conn.go`), the pool and its bursts (`pool.go`), HTTP/3 (`http3.go`), cookies, redirects, retries, WebSocket, fingerprint |
| `internal/profile/` | the profile schema, inheritance and validation |
| `internal/fingerprint/` | JA3, JA4, JA4H, Akamai |
| `lib/` | the cgo exports the Python side calls |
| `profiles/` | the 56 profiles; `scripts/gen-devices.py` owns the phone pool, `scripts/gen-resources.py` the resources sections from `capture/subres/` |
| `cmd/curlpro/` | capture, validate, diff, collapse, list |
| `docs/` | schema, capture method, fingerprint spec, research, the stage-by-stage record |
| `python/tests/` | the behaviour, one file per feature; `rawserver.py` is the raw-header stand |
