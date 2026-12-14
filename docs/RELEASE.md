# Releasing a version

The package is built and published by the
[.github/workflows/wheels.yml](../.github/workflows/wheels.yml) workflow, on a
`v*` tag. The same tag runs
[bindings-release.yml](../.github/workflows/bindings-release.yml): the npm,
NuGet, Maven and PHP packages and the native archives, each published only
when its registry token is in the secrets ([bindings/README.md](../bindings/README.md#packages)).

The first release was **0.2.0, 5 September 2026**:
[pypi.org/project/curlpro](https://pypi.org/project/curlpro/). The current one is
**0.41.1**. The catalogue now includes 416 profiles with individual baselines.
The ClientHello JSON decoder accepts numeric TLS identifiers alongside names.
This patch also includes fixes to profile loading, protocol selection and
the bindings. CI runs the complete Python suite with Chrome, local HTTP/2
and HTTP/3 stands and a free-threaded interpreter.

**0.41.0** — a minor, for two profile fields and a value in the fingerprint.
The Firefox profiles open HTTP/2 on stream 3, as Firefox does. Gecko's
`Http2Session` starts its count there — stream 1 is kept for an HTTP/1.1
Upgrade it never makes — and every `firefox-*` profile and `tor-14-macos`
sent its first request on stream 1: fhttp's count, which no profile could
change and nothing the project compared carried (JA3, JA4 and the Akamai
string read the same for both). Reported against ServicePipe, which refused
all 56 Firefox profiles on the first request and let a live Firefox 159
through from the same address; measured on the stand that day — Firefox
159.0.1 and 161.0.1 open every connection on stream 3, Chrome 158 on 1 — and
on ServicePipe: `firefox-159-windows` of 0.40.1 got its 403, the same profile
with the stream got the API's own 401 and the cookie class a live Firefox
gets, `firefox-161-windows` the same, and `firefox-161-macos` the 401 with
the class the report saw for macOS. The profiles say it as data,
`http2.first_stream_id`, on the Gecko bases and on okhttp — whose
`Http2Connection` counts from 3 too, and whose HEADERS frame carries no
priority block at all (`stream_weight` 0; the okhttp profiles and the Android
applications on them had sent fhttp's 256, exclusive). Both okhttp facts are
read from its source at 4.10 and 5.5, not measured. `fingerprint()` lists the
connection's opening frame by frame — `http2_frames`: the SETTINGS, the
WINDOW_UPDATE, any PRIORITY frames, and the HEADERS frame with its stream,
flags and priority — `first_stream` is the number alone, and `diff()`, `==`
and `hash()` compare the frames. `cmd/hcapture` records the same of a browser
(`h2_stream` on every request, `h2_opening` on a connection's first);
`capture/h2open/` holds Firefox 159.0.1's, Firefox 161.0.1's and Chrome 158's,
and the tests hold every profile's preview to the bytes a server received and
the three profiles to their browsers' captures, frame for frame. `curlpro
capture` reads the request's weight and stream off the echo-server's reply
under whatever stream the request came on: it had looked for stream 1 only,
which is how a captured Firefox lost its weight (0.40.0) and its stream. The
report also saw a Firefox hello without `compress_certificate` and could not
place it: it is the hello of a retry. A request Firefox sends again, after
the connection it went out on died, is on a socket flagged IS_RETRY, for
which no certificate compression is set — reproduced on the stand
(`hcapture -close`), and by the profiles (`tls.retry_omits_cert_compression`)
on the resend after a reused connection died. Firefox also evicts the peer's
TLS tickets before the retry (`nsHttpTransaction::Restart`, seen in its own
log), so the retry is a full handshake and the next connection resumes from
the retry's ticket; the Firefox profiles do the same. And a third: Firefox's first
fetch with credentials "omit" did a full handshake with tickets for the host
in hand. Both browsers keep TLS sessions by the top-level site and by
whether the connection carries credentials — Chromium's session cache key
has the NetworkAnonymizationKey and the privacy mode, Firefox's peer ID
`anon:` and the partition key — and the session's ticket cache is kept the
same way now, where one cache had served everything and a request without
credentials resumed with a ticket no browser would offer. Firefox keys its
connections by credentials too, and bridges the two kinds with a connection
that is experienced — an HTTP/2 one handed a request after it came up, so
from its second request on (`nsHttpConnectionMgr::GetOrCreateConnectionEntry`):
the Firefox profiles had kept both kinds on one connection always, as the
stand shows, where a connection to localhost is up before the request
reaches it. A preflight goes without credentials on a session with
credentials "include" as well. Measured on `hcapture -origins` with and
without `-close` (Firefox 161.0.1, Chrome 158; `capture/anon/`) and in
Firefox's own log against a real host; the tests make the page's fifty-odd
requests through a session of the profile and get Firefox's connections and
Firefox's resumptions, request for request. The profile format, and a
bundle's `min_abi`, is 0.41.0. 366 profiles, 56 captured.
Before it, **0.40.1** — a patch: Apple's newest browsers, derived (no Mac or iPhone is on the
stand; every User-Agent is a real string seen in traffic). Firefox 155 to 161
for macOS on the Windows captures of the same versions, Safari 27.2 for macOS
on the captured 26.0.1, an iOS 27 pool for `safari-27-ios`, and Chrome, Firefox
and Edge on the iPhone — `crios-159-ios` (the real iOS version and the build),
`fxios-162-ios`, `edgios-158-ios` — on Safari for iOS 27, since every browser on
iOS is WebKit. Safari 27 was checked against curl-impersonate's Safari 27.0
signatures: iOS 27 sends macOS Safari's hello where iOS 26.0 sent its own
(AES-256 first among the TLS 1.3 suites, X25519MLKEM768, no session_ticket) and
adds Upgrade-Insecure-Requests to a navigation; macOS 27 added zstd to
Accept-Encoding — `safari-27-ios` and `safari-27-macos`, derived from Safari 26
before, carry what the signatures show. A profile for iOS or
iPadOS takes Safari's family — its cookies and preflight — whatever its name;
`yandex-26.10-ios` had Chromium's. Safari 27 speaks HTTP/3: SETTINGS
(`1:16383;7:100;GREASE`), pseudo-headers and QUIC transport parameters from
the same signatures, the QUIC ClientHello derived from Safari's TCP one as
BoringSSL builds it for QUIC (TLS 1.3 only), the Initial packet framed as
uquic's `firefox116` parrot — the last two not measured. Two fixes came with
it, both on every profile that speaks HTTP/3: uquic had held four connection
IDs whatever the client advertised since its move to quic-go 0.59.1, so a
client advertising more lost the connection to CONNECTION_ID_LIMIT_ERROR as
soon as a server honoured the limit (Safari advertises 64) — it holds what was
advertised again, a patch in the vendored `conn_id_manager.go` that
`TestEveryHTTP3ProfileCompletesARequest` guards; and the SETTINGS frame
carries only what the profile lists, where a `6:10485760` of the transport's
had followed any profile that did not list 6. The profile format, and a
bundle's `min_abi`, is 0.40.1: a library before it would read Safari 27's
HTTP/3 and lose its connections. Nothing new in the ABI. 366 profiles, 56
captured, 51 with HTTP/3.
Before it, **0.40.0** — a minor, for a new value in the ABI. The HTTP/2 HEADERS frame's
priority is the browser's on every request. The Firefox profiles from 155 had sent Chrome's — weight 256,
exclusive, fhttp's default where a profile named none — and the others one
weight for everything, where Firefox weighs a request by its loader (42 a
document, 22 a fetch, 12 an image, 32 a font, never exclusive) and Chrome by
the urgency of its `priority` header (256 for u=0 to 110 for u=4,
exclusive). Reported against ServicePipe, which let a live Firefox 160
through and refused every Firefox profile; with the fix `firefox-155`, `157`
and `160`, refused before, pass, and `161` with them. `cmd/hcapture` records the block now
(`h2_priority`), and the profiles carry it as data: `http2.stream_weights`
and `stream_weight_urgency`, which an older library refuses — the profile
format, and a bundle's `min_abi`, is 0.40.0. The same anti-bot refuses every
hello without ML-KEM — Chrome 98 to 130 and Chrome 131 for Android among them,
the hellos those versions really sent — and lets them through with it:
`post_quantum="mlkem"` renames Chrome 124–130's Kyber draft and adds the
group where there is none, the profiles themselves unchanged, and the
fingerprint (`hello_edits`) and `audit()` (`hello_not_the_browsers`) say the
hello is no longer the browser's. 355 profiles, 56 captured.
Before it, **0.39.0** — a minor for one change: the default profile is
`chrome-158-windows` (Chrome 158.0.8127.88, captured whole on 2026-11-29),
where 0.34 to 0.38 had `chrome-157-windows`. The two send the same ClientHello,
HTTP/2 frames and header sets; what differs on the wire is the User-Agent's
major, the brands (`"Chromium";v="158", "Not.A/Brand";v="24"`) and the identity
pool's builds. A caller who names a profile sees no change. The bindings'
examples and the cross-language JA4 check name `chrome-158-windows` too
(they had named 156). Nothing new in the ABI. 355 profiles, 56 captured.
Before it, **0.38.1** — a patch: the newest browsers. Captured on the stand:
`chrome-158-windows` (158.0.8127.88, 157's hello, frames, header sets,
resources and cache behaviour), `firefox-160-windows` and `firefox-161-windows`
(159's hello and header sets), `opera-141-windows` (141.0.6089.33 on Chromium
158: Chrome 158's to the byte) and `brave-1.100-windows` (1.100.59 on Chromium
158: 1.98's traits, and eight client hints — the viewport's width and height
added, the legacy `viewport-width` not). Derived: `chrome-159-windows`,
`-macos` and `-android` on the 158 capture (159 is stable but not yet offered
to the stand), `edge-158-windows`, `opera-141-macos`; `chrome-158-macos` and
`-linux` stand on the capture now. A profile without an identity pool answers
only the viewport hints its values carry (it had added `viewport-width` from
`sec-ch-viewport-width`). `curlpro capture` stops the browser it ran —
Firefox re-executes itself on a fresh profile and outlived the run — and keeps
the parent's header order when the browser sends a header the parent does not.
Nothing new in the ABI; the default stayed `chrome-157-windows`. 355 profiles,
56 captured.
Before it, **0.38.0** — a minor, with 0.37's changes in it (0.37 was never released on
its own): the fifth and sixth lists of a transparent proxy. `alt_svc: false`
is no unasked-for HTTP/3 at all — an HTTPS record's `alpn=h3` had still led to
QUIC; an HTTP/3 response's `conn` is as full as a TCP one's, `verified` from
the chains the handshake built; `curlpro_profile_from_wire` stands without
`based_on` (`permute_extensions` from the hellos); `connect_unreachable`; and
the caller's own transport — `"dial": "caller"` asks for every connection,
TCP and QUIC's UDP, on the ready queue, `curlpro_dial_result` answers. 346
profiles, 51 captured.
Before it, **0.36.0** — a minor: the fourth list of a transparent proxy. The server's
SETTINGS and connection WINDOW_UPDATE on every connection's description
(`peer_settings`, `peer_window_update`, HTTP/3's from its control stream), a
connection opened ahead of its first request (`curlpro_preconnect`), a profile
built from a client's own bytes (`curlpro_profile_from_wire`: the HPACK fields
read off its header blocks — Chrome 156's and Firefox 159's give back their
profiles' — and the QUIC hello out of its Initials), `local_address`,
`connect_authority` through a proxy that speaks HTTP/1.1 or is cleartext. A
profile bundle asks for the profile format's version, 0.33.0, not the
release's: 0.22.x takes the bundles of later releases. 346 profiles, 51
captured.
Before it, **0.35.0** — a minor: the third list of a transparent proxy. A plain CONNECT on
HTTP/2 through an HTTPS proxy from `curlpro_upgrade_open` (`connect_authority`),
on the proxy's connection with the profile's hello, SETTINGS and HPACK, as
Chrome tunnels through googlezip.net; the connection an upgrade came over
(`info`); the trailers as they came (`trailers_raw`). A profile whose
pseudo-header order names only some of them no longer drops the rest (fhttp
edit r). 346 profiles, 51 captured.
Before it, **0.34.0** — a minor, and the first with one version for everything: the
package jumped from 0.22.1 to the native library's number, so the wheel,
libcurlpro, the header and the bindings' packages all say 0.34.0, and a patch
adds nothing to the ABI from here on. The default profile is
`chrome-157-windows`, as 0.22.1 announced. For a transparent proxy, the second
list: each 1xx response handed to an asynchronous caller the moment it is read
(`interim_events`), the request-target sent byte for byte (`target_raw`),
`resolve` behind a proxy either left to the proxy or pinned to the table's
address (`resolve_via_proxy`, `conn.resolved_by`), and HTTP/3's failures with
a phase and the transport codes TCP has (`quic_protocol` beside them).
346 profiles, 51 captured.
Before it, **0.22.1** — a patch: Chrome 157.0.8103.39 captured (`chrome-157-windows`: 156's
hello, frames, header sets, resources and cache behaviour, with its own pool;
taken from Google's enterprise installer, unpacked, since the stand's updater
did not offer it), `chrome-157-macos` and `-linux` standing on it, and
`chrome-158-windows`, `-macos` and `-linux` derived (158 was in an early
rollout no client of the stand was in). `curlpro capture -based-on` had been
writing deltas without their captured hello — a wrapper field shadowed the
profile's `tls` — and writes it now. The default stays `chrome-156-windows`
until the next minor. 346 profiles, 51 captured. ABI 0.33.0.
Before it, **0.22.0** — a minor: what goes on the wire changed again, measured each time.
The HTTP/2 header blocks of the Chromium and Firefox profiles are encoded the
way Chrome 156 and Firefox 159 encode them, field by field (`cmd/hcapture`
records each field's HPACK form now; Go's encoder differed in 114 of Chrome's
203 recorded fields and 89 of Firefox's 114): which fields go into the dynamic
table, which stay literals, which entry a literal names, when Huffman is used —
`http2.hpack_indexing_policy`, `hpack_name_index`, `hpack_huffman` on the 30
profiles that bring their own HTTP/2 settings. The path and query go as
Chromium writes them (Go had re-escaped `| ^ [ ]` and passed a space in the
query onto the request line); a body announced with `Expect: 100-continue`
waits for the `100`. The C ABI is a public interface with bindings for C, .NET,
Node.js, Java, Rust, PHP and Go, and it gained what a transparent proxy needs:
a request body written in flight, trailers, the raw connection after a `101`
and WebSocket over HTTP/2, the header block as given and as received,
compressed bodies relayed as they came, each response's connection and
timings, codes for the transport's failures with the phase they struck in,
shared TLS tickets, a request's own connection, a TLS dial for protocols other
than HTTP, and a handle an event loop waits on. 343 profiles, 50 captured.
ABI 0.33.0: profile fields an older library refuses.
Before it, **0.21.0** — a minor: the fingerprints the corpus did not have. Yandex Browser
26.10 and Brave 1.98 are captured on Windows — Yandex's Chrome 152 hello with
its own brands and build (the capture clicks the browser's own certificate
exception over DevTools), Brave's hello without trust anchors, `Sec-GPC` on
every request and an `Accept-Language` weight farbled per site and session as
Brave does it — and Yandex has a pool on every system: Windows releases and
machines, and macOS, Linux and iPhone twins derived from real 26.10 strings
(on iPhone WebKit, on Safari 26's hello, with Yandex's own string). Twenty
profiles are transcribed from tls-client — OkHttp 4.10 on Android 7 to 13
and the TLS of the Zalando, Nike, Mesh, Confirmed and MMS apps, field for
field and each checked against tls-client's own build of the spec, and Brave
1.88 on the captured Chrome 146 hello. 343 profiles, 50 captured, 28 distinct
JA4 values. ABI 0.30.0: profile fields an older library refuses.
Before it, **0.20.0** — a minor: the client hints are Chrome's whole. A session answers
every hint a desktop Chromium answers — the machine (`device-memory`, `dpr`,
the viewport), the network (`rtt`, `downlink`, `ect`, with Chromium's per-site
noise) and the preferences (`sec-ch-prefers-*`) — a navigation in the browser
process's sequence, and a page's request (fetch, XHR, a subresource) laid out
the way Blink's header map hands it to the network stack: rapidhash over the
case-folded name, WTF's table, the caller's own headers placed where Chrome
places them (88 requests of Chrome 155 and 156, all in the model's order).
Hints come from a top-level navigation's `Accept-CH` only, go to other origins
as the page's `Permissions-Policy` delegates them, and into frames in the
navigation sequence (Chrome 156 with a delegating policy, matched). The values
are the device's: every pooled identity names its machine — the 46 phones
their screens, scale factors and memory, a navigation on a phone reporting the
viewport scaled to 980 wide, Macs by CPU — and the network is Chromium's own
default for the connection. `chrome-156-android` is derived on the captured
Chrome 156 (Chrome 152 for Android had sent the desktop's hello). 318
profiles, 48 captured. ABI 0.29.0: device fields an older library refuses.
Before it, **0.19.0** — a minor: what goes on the wire changed again, measured each time. A
Firefox profile now takes an origin's ECH configuration too, with NSS's inner
hello (measured against Firefox 159 on `cmd/echstand`); HTTP/3 carries ECH, so an
ECH origin with an h3 record goes to HTTP/3 (Chrome 156 over QUIC, matched — and
`supported_versions` compressed there, as BoringSSL does for a TLS 1.3-only
outer); a Chromium connection resumes inside ECH (the PSK in the inner hello
alone, Chrome 156's resumed hello matched); DoH requests are each browser's own
to the bytes of the query (ID 0, EDNS padding to 128, Firefox's no-address ECS,
its anonymous GET). A guessed QUIC connection is raced against TCP as Chrome's
JobController races them; HTTP/3 asked for outright travels through a SOCKS5
proxy that relays UDP (UDP ASSOCIATE). The profile corpus is published between
releases as a bundle signed with Ed25519 that `curlpro.update_profiles()`
fetches, checks and loads; `s.browser()` acts on its tab through `b.page`
without a trace (trusted input, an isolated world, never `Runtime.enable`). The
multipart boundary is Blink's table again (the `+` and `/` of the old one broke
strict parsers) and Firefox 135's `----geckoformboundary` for Firefox 135+.
Data: Chrome 156 (the default now), Firefox 159 and Opera 139 captured; Chrome
157 and Edge 156 derived; 317 profiles, 48 captured. Wheels: Windows on ARM64
added; no musl wheel (golang/go#54805). ABI 0.28.0: the bundle loader is a new
native function. Before it, **0.18.0** — a minor, because what goes on the wire changed without anyone
asking: a Chromium 108+ or Firefox 133+ session asks DNS for the origin's HTTPS
record (RFC 9460) before it connects, as those browsers do, and acts on it — an
`alpn=h3` record sends the first request to HTTP/3, and on a Chromium profile an
`ech` record makes the ClientHello real ECH (RFC 9849), its inner hello
BoringSSL's, measured against Chrome 155 on the new `cmd/echstand` and matched
field for field (`scripts/patch-utls.py` carries it on the vendored uTLS); a
rejection with retry configurations is retried once, as Chrome; a network
that drops ECH (Russia's does, to every Cloudflare site) gets one more
connection without it, where Chrome would fail, and the process leaves that
public name alone for ten minutes. `dns=` takes
servers or DNS over HTTPS, with Chrome's own DoH request; behind a proxy nothing
is resolved locally. Beside it: Firefox 158 captured; `image/jxl` in the Accept
of Chrome 155's documents and images and Firefox 158's images, measured; the
derived Chrome 155/156 for macOS and Linux on the captured Chrome 155; Chrome
152/153's trust_anchors drawn once per session, as each browser process did. Not
yet: ECH over QUIC (an ECH origin stays on TCP), resumption inside ECH,
Firefox's inner hello. ABI 0.27.0: `dns` is configuration an older library
would ignore, and `trust_anchors_order` does not load into one. 310 profiles.
Before it, **0.17.1** — a patch, from one field report and the re-checks it set off; every
change is to what a profile sends, each now matching the browser measured on a
bare socket and the browser's own source at its release tags. The report took
`firefox-155/156/157` — fifteen ciphers, Chrome's cipher hash in JA4, Gecko's
order — for a hello no browser sends; Firefox itself turned 0xc009 off in 151
and 0xc00a in 154, and Firefox 157.0.1 sent exactly that hello, field for field.
The same reading found `firefox-151-*` with 150's seventeen ciphers; they send
151's sixteen. In Chrome two things were wrong: the trust_anchors list, which
Chrome's root store cut from 32 to 28 in 153 and Chromium never permutes
(sorted bytewise from 154), went out as 152's 32 in a new order per connection
from every profile since 153; and the GREASE ECH length, which BoringSSL draws
from four per connection, stayed the one a capture caught on every replayed
Chromium profile (151 and later, Android 152, Edge 153/154, Opera 136). Now
`chrome-155-windows`, the default, matches Chrome 155.0.8059.40 field for field.
`curlpro capture` writes a capture's own trust_anchors list. 18 distinct JA4.
ABI 0.26.0, the native library rebuilt.
Before it, **0.17.0** — a minor, because what goes on the wire changed without anyone
asking: a session that names no profile is `chrome-155-windows`, captured live
on 2026-10-10, where it was `chrome-151-windows`, and a desktop Chromium
profile without `device=` answers `Accept-CH` with its version's newest build
(155.0.8059.40) instead of the first (155.0.8059.12), a build Chrome's own
updater leaves few users on. Beside them, proxies: an `https://` proxy is
greeted with the profile's own ClientHello, where Go's said "Go" before
anything else was sent (13 ciphers, 10 extensions, no ALPN), and tunnelled
over HTTP/2 when it offers `h2` — every tunnel a stream on one connection, with
Chrome's priorities, where each had paid a handshake; `masque://` is a proxy
reached over HTTP/3, the only kind that carries `http3=True` to the target —
CONNECT and CONNECT-UDP as Chrome writes them, its packet sizes, checked
against the Chromium source. Every redirect hop keeps its own response
headers (`r.history[0].header("set-cookie")`), where only the jar remembered
them. In the corpus, `chrome-155-windows` and `firefox-157-windows` captured
(155's hello, frames and header order are 153's; 157 differs from 156 only in
the User-Agent), Chrome 156 and the macOS and Linux Chrome 155 derived and
marked, the identity pools on every 154 build to .100 and on 155 and 156: 309
profiles, 44 captured whole, 13 derived. `curlpro capture` trusts the stand in
Firefox by itself, keeps a parent's measured header order when a capture
agrees with it, and refuses a parent that is not measured. ABI 0.26.0: the
redirect headers are a field Python reads, which an older library leaves
empty without a word.
Before it, **0.16.0** — a minor for what it adds: `gpu="high-performance"` on
`BrowserSolver`, `s.browser()` and `curlpro.browser.Chrome` runs the browser on
the discrete GPU of a dual-GPU machine, through Chromium's own
`--force-high-performance-gpu`, which works on Windows too. Measured on a
laptop with an Intel Iris Xe and an RTX 4050: of 368 values a page reads, 17
moved — the WebGL renderer strings, four uniform limits, every drawn pixel —
and nothing else; each card is a whole, real identity. And a fix: about one
Chrome in twenty took ~10 s to exit and some outlived the kill, and `close()`
then raised `TimeoutExpired` out of `__exit__` — a solve that had passed
reached the caller as that exception. A browser slow to die is now left to
die, its profile removed at exit. Python only, ABI 0.25.0.
Before it, **0.15.2** — a patch, from one field report (a Qrator solver for
`login.mts.ru`, ported from curl_cffi). `list_profiles()` answered `[]` in a
fresh process, the one profile function that did not load the bundled set
first — so `name if name in list_profiles() else default` sent every
User-Agent to the default, a ClientHello of the wrong version. `r.challenge`
knows Qrator, by the rules the report measured on the wire, and tells a 403
that is a verdict (`X-Qrator-Validate-Result`) from a bare one that is not
(`kind="no-verdict"`: what was sent could not be read). A header value is
still the list of values, and now also equal to and printed as the string
requests gives, so ported `r.headers.get(name) == "captcha"` is true when it
should be; converted on first read, at no cost to building a response.
`AsyncSession` names itself for an unknown argument. Python only, ABI 0.25.0.
Before it, **0.15.1** — a patch: `BrowserSolver().session_options()` failed once the
installed Chrome was a build the profile's device list did not have — Chrome
154.0.8037.93 arrived overnight on a machine whose profile knew builds up to
.58, and every solver session failed with `ConfigurationError`. A build the
list lacks now gets the list's newest device of the same OS release with the
browser's own build in it, so the client hints say what the browser says.
Python only, ABI 0.25.0. Before it, **0.15.0** — a minor for what it adds;
nothing a session already sent changes.
A response says which anti-bot's challenge or block it is (`r.challenge`), and a
session with a `solver` gets past a challenge: `BrowserSolver` passes it in the
Chrome installed on the machine — started with the URL on its command line,
read through its own DevTools endpoint, no page attached, no `Runtime.enable`,
`navigator.webdriver` off without the infobar that would show it, a
Turnstile checkbox clicked along a person's path — and the session goes on
with that browser's own fingerprint; a session of another version is refused.
`Identity` keeps one visitor: the proxy's country, time zone and languages, in
the session's `Accept-Language` and in its browser's page and every worker.
`s.browser(url)` opens the session in its browser and brings the cookies back.
The browser starts light (seven flags measured to change nothing a page reads)
and can stay open between solves. The collector of async results no longer
dies of an exception — on free-threaded Python near the commit limit it met
`MemoryError` and left every waiting request waiting for ever
(docs/STAGE23-RESULTS.md). Python only: the native library, ABI 0.25.0, is
0.14.0's. Before it, **0.14.0** — a minor, because what goes on the wire changed without anyone
asking: a navigation is keyed by its own site, so a link from one site to
another no longer rides a connection opened under the first; the Firefox
profiles key connections by the top-level site, where 0.13 kept one pool, and
send a third party the cookies it set under the same top-level site
(Total Cookie Protection), where they sent it none; a Chromium profile keeps a
`Partitioned` cookie for the top-level site it was set under; a Safari profile
keeps nothing a third party sets. Beside them: an HTTP cache off by default —
`cache=` on the session, fetch()'s cache modes per request, the validators
where Chrome 154 and Firefox 156 put them — `top_level=` for a request made from
a frame, a cookie's `partition` in export and import, and the per-request costs
cut: HTTP/1.1 header assembly almost three times cheaper, the Python side of a
request four times with a response of 26 headers (docs/STAGE22-RESULTS.md).
ABI 0.25.0: the cache and the top level are configuration an older library
would ignore. Before it, **0.13.0** — a minor, because what goes on the wire changed without anyone
asking: the pool spends connections as the profile's family does (a burst of
first requests races four handshakes in Chromium and six in Firefox and rides
one HTTP/2 connection; Chromium pools names by address and keeps
uncredentialed requests and other sites' pages on connections of their own),
and a credentialed cross-site fetch from the Chrome 153 and Firefox 156
profiles carries `sec-fetch-storage-access` as those browsers do. Beside them:
seventeen measured resource kinds behind `resource=` and `crossorigin=`,
`load_page()`, free-threaded Python (3.14t) tested in CI with the GIL off, a
start-up race in the loading of the bundled profiles fixed, and header
assembly three times cheaper (docs/STAGE21-RESULTS.md). ABI 0.24.0: a profile
with a `resources` section does not load into an older library. Before it,
**0.12.0** — a minor, because three defaults changed: a buffered response is
capped at 100 MiB unless `max_response_size` says otherwise, a request whose
reused keep-alive connection dies before any response byte is sent once more
on a new connection (any method, as Chromium does), and `response.headers` is
a `Headers` — still a dict of lists, looked up by any case. Beside them, from a
field report and three code reviews (docs/STAGE20-RESULTS.md): `device_kind`,
`curlpro.errors`, typed verbs (`RequestKwargs`), exact `rollback_cookies`, the
proxy of the environment on streams and WebSockets, and some thirty fixes in
the Go client, the FFI boundary and the Python package; in the corpus, the
HTTP/2 SETTINGS of fourteen old profiles (transcribed, marked with
`source.covers`), 41 brand lists computed as Chromium computes them, and eight
derived presets for the versions current on 2026-09-26 — Chrome 154, Edge 154,
Opera 136, Safari 27 — marked `source.kind = "derived"`, 302 profiles in all.
ABI 0.23.0: `device_kind`, `source.covers` and `derived` do not load into an
older library. Before it, **0.11.0** — a minor, because `list_profiles()` now returns 294 names where it
returned 56: 238 profiles transcribed from `0x676e67/wreq-util` joined the
corpus, each a delta on a captured profile with a `source` block, `measured:
false` in `capabilities()` and a `transcribed_profile` audit finding;
`list_profiles(measured=True)` is the captured list, and code that draws a
profile at random should use it. Beside them: `chrome-153-windows` and
`firefox-156-windows` captured live, `edge-153-windows` and three Chrome macOS
variants derived from the Windows captures, `fingerprint().device` naming
the phone actually chosen, and identity pools — Windows release and Chrome
build, macOS version and CPU, iOS version, the Ubuntu token — on the 151–153
desktops (with the `client_hints` section they lacked), the iOS Safari and the
Firefox Linux profiles, drawn by `device="random"`. ABI 0.22.0: a profile file with a `source` block
does not load into an older library, and `list_profiles(measured=)` reads a
new capability. Before it, **0.10.1** — a patch on 0.10.0 for two edges a third field report found the
same day: a response to an uncredentialed fetch no longer sets cookies, and an
`AsyncSession` response carries `preflights`, `history` and `elapsed` like the
sync one; an imported cookie with an IP-address domain is now actually sent.
ABI stays 0.21. Before it, **0.10.0** — a minor, because a request made from a `page` now sends what the
browser sends and already-written code sees the difference on the wire: a
cross-origin fetch carries no cookies unless `credentials="include"` (and then
only what `SameSite` allows, by the browser family's measured rules), a
non-simple cross-origin fetch is preceded by the CORS preflight — checked,
cached, refused as `CORSError` — and `Origin` turns `null` along a redirect
where the Fetch standard says so. `samesite=False` and `preflight=False` are
the way back. Beside it: `ProxyError` with `stage` and `status` and the
permanent `ProxyAuthError` replace one empty code for four proxy outcomes;
`audit()` judges the sets requests actually went out with; `headers_for()`
spells HTTP/1.1 names as the wire does; `capabilities()` gained
`fetch_metadata` and `cookies`. All of it from a second field report on
0.9.0, all of it measured on Chrome 153 and Firefox 156
(`docs/STAGE18-RESULTS.md`). ABI 0.21.0: a wheel carries the matching
library, a source build needs `go build` again.

## What happens on a tag

1. **version** — compares the tag with every place the version is written
   (`python scripts/version.py check vX.Y.Z`: pyproject, the library, the
   header, the bindings). It runs first and everything waits on it: a `v0.3.0`
   tag while `version` still said `0.2.0` would build and publish a `0.2.0`
   wheel silently, and a number taken on PyPI is not freed by deleting it.
2. **build** — wheels on five platforms: Linux x86-64 and arm64, macOS Intel and
   Apple Silicon, Windows x86-64. Each is built on its own machine: cgo does not
   cross-compile without the target platform's toolchain.
3. Every wheel is checked where it was built: it installs, finds the profiles
   inside the package and opens a session. The check **does not depend on anyone
   else's service** — a release has to pass on a day when browserleaks is down;
   the fingerprint is asked for in a separate step with `continue-on-error`, for
   information only.
4. **sdist** — the source archive for platforms outside the list. The Go module
   and the profiles are put into it, and the contents are checked: there was a
   time when the archive came out empty (0 Go files) and the promise that it
   "builds the native part itself" was not kept.
5. **publish** — the upload to PyPI, the trusted way.

## What is configured once

Publishing goes the **trusted way** (trusted publishing): PyPI verifies the
signature of the run itself in GitHub, and no token needs to be kept in the
repository's secrets at all — there is nothing to steal.

1. A publisher is registered in the project's settings on PyPI:

   | Field | Value |
   |---|---|
   | Owner | `int3re` |
   | Repository | `curlpro` |
   | Workflow | `wheels.yml` |
   | Environment | `pypi` |

2. A `pypi` environment with a required approval (*Required reviewers* →
   `int3re`) is created in the repository. A push to the public index cannot be
   taken back: an occupied version is never freed, and without the approval one
   wrong tag would cost that number for good. The approval is the last place an
   error can still be stopped.

## How to release

```bash
# 1. Raise the version — in every place at once (pyproject, lib, header, bindings)
python scripts/version.py set X.Y.Z
# 2. Make sure everything is green
go test -race ./internal/... && cd python && python -m pytest tests -q -m "not network"

# 3. A dry run: builds everything but publishes nothing — publish only fires on a tag
gh workflow run wheels.yml --ref main

# 4. Tag and push — the same version as written, or the version job stops it
git tag -a vX.Y.Z -m "curlpro X.Y.Z"
git push origin vX.Y.Z
```

The workflow then builds the wheels and stops at the environment approval.

**The dry run before the tag is not a formality.** The very first one found two
defects, either of which would have wrecked the release: the `macos-13` runner no
longer exists (GitHub keeps the two latest versions of an OS), and a job asking
for it does not fail but queues for ever — while `publish` waits for all five
wheels. And the macOS platform tags promised `10.15` and `11.0` while Go 1.27
requires macOS 13: on 11 and 12 pip would have installed a wheel that cannot
load.

## After the release

The wheels and the archive are attached to the
[GitHub release](https://github.com/int3re/curlpro/releases), so that installing
without reaching the index is possible:

```bash
gh release create vX.Y.Z --title "curlpro X.Y.Z" --notes-file NOTES.md dist/*
```

The files are taken from the artefacts of the same run that was published: then
the checksums agree with the index byte for byte, and that is worth verifying —
`SHA256SUMS.txt` sits next to them for exactly that.

## Profiles between releases

Captures land more often than releases: browsers ship every two weeks. The
corpus is published on its own as a signed bundle that
`curlpro.update_profiles()` fetches:

```bash
python scripts/publish-profiles.py            # build, sign, replace the assets of the `profiles` release
python scripts/publish-profiles.py --dry-run  # build and sign only
```

The bundle is every profile of the committed tree, stamped with the package
version (a bundle older than an installed package is ignored by it), the
profile format's version as the oldest library that reads it (`FormatVersion`
in internal/profile/format.go, 0.33.0 so far: 0.22.x takes the bundles of
later releases), and the commit; it is signed
with the maintainer's Ed25519 key — `--key`, `CURLPRO_SIGNING_KEY`, or
`%APPDATA%/curlpro/profile-signing.key` (`~/.config/curlpro/` elsewhere) —
whose public half is compiled into the library (`internal/profile/bundle.go`).
The private key never enters the repository; losing it means a new key in a new
release, and the old bundles stop being trusted by it.

## The native part's version

Since 0.34.0 the library's version (`Version` in
[lib/curlpro.go](../lib/curlpro.go)) **is** the package version — before it, the
two were numbered apart and package 0.22.1 carried ABI 0.33.0
([VERSIONING.md](VERSIONING.md) says why they joined). A patch therefore adds
nothing to the ABI: a new export or configuration field waits for a minor.

`REQUIRED_VERSION` in `python/curlpro/_ffi.py` is the floor, not the version,
and is raised when Python starts depending on a new export or a new
configuration field. Without that an old library ignores unknown fields
silently: an option is passed and does not take effect — which looks like a
logic error rather than a stale build. An hour of runs against the wrong code
was once lost to that trap.
