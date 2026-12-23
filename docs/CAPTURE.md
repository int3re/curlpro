# Capturing a reference fingerprint

For Windows and BrowserAutomationStudio, see the [Russian guide to capturing and importing a curlPro preset](BAS-PRESET.ru.md).

The recipe for "a new Chrome came out, a profile is needed". The commands were
checked on Windows/Git Bash.

## The quick way: take one that exists

Before capturing anything, check whether a ready-made signature already exists:

```
https://raw.githubusercontent.com/lexiforest/curl-impersonate/main/tests/signatures/<name>.yaml
```

**43 files**, Chrome 98→150 (including android and a split by OS), Safari
15.3→26.0.1 (including iOS), Firefox 133/135/144, Edge 98–120, Tor 14.5. One
usually appears within a few days of a browser release.

The structure of each file: `browser{name,os,version}`,
`signature.options.tls_permute_extensions`, `signature.http2.frames[]`
(SETTINGS/WINDOW_UPDATE/HEADERS with `pseudo_headers` and the full ordered header
list), `signature.tls_client_hello{ciphersuites, comp_methods, extensions[] with
decoded fields, handshake_version, record_version, session_id_length}`,
`third_party{akamai_hash, akamai_text, ja3_hash, ja3_text, ja3n_hash, ja3n_text,
user_agent}`.

Caveats:
- with `tls_permute_extensions: true` (Chrome) the `extensions:` list is **one
  observed permutation**; only JA3N is stable. Firefox and Safari files have no
  `options` block — their order is fixed and authoritative.
- `curlpro capture` derives `permute_extensions` from the samples: if the
  extension order (with GREASE reduced to a marker) differs in at least two
  samples it is `true`, otherwise `false`. At least two samples are needed; the
  field used to be written as `true` always, and a captured Firefox came out with
  a shuffling profile.
- the Safari files have **no `third_party:` block** — there will be no ready-made
  JA3
- `4588` = `0x11EC` = X25519MLKEM768 (Chrome 124–130 used `25497` =
  X25519Kyber768Draft00)
- ⚠ **`browsers.json` is a stale build manifest** (`{name, browser, binary,
  wrapper_script}`) with **zero** fingerprint data in it. Do not use it. The live
  list of targets is `docs/fingerprints.rst`.
- the project's documentation notes: *"Chromium-based browsers all share the same
  fingerprints, except for `User-Agent` and `sec-ch-ua-platform`"* — Edge, Brave
  and Opera need no TLS profile of their own.

## The full way: capture it yourself

### 1. The stand

`echo-server` from the [wi1dcard/fingerproxy](https://github.com/wi1dcard/fingerproxy)
releases — that one, not the proxy itself.

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -days 3650 \
  -nodes -keyout tls.key -out tls.crt -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,DNS:*.localhost,IP:127.0.0.1"

./echo-server -listen-addr localhost:8443 -verbose
```

The endpoints:
- `GET /` — text: the User-Agent, the full ClientHello record in hex, JA3, JA4,
  the HTTP/2 fingerprint
- `GET /json` — `{"ja3":…,"ja4":…,"http2":…}`
- **`GET /json/detail`** — the important one.
  `detail.metadata.ClientHelloRecord` in base64 (the raw TLS record), the full
  `ConnectionState`, the `HTTP2Frames` structure (`Settings[]`,
  `WindowUpdateIncrement`, `Priorities[]`, `Headers[]` in wire order), and the
  parsed `ja3`/`ja4` objects with `ReadableCipherSuites`,
  `ReadableAllExtensions`, `ReadableSupportedGroups`,
  `ReadableSignatureAlgorithms`, `ja3_raw`.

One `/json/detail` response is enough to compose a profile.

⚠ Go canonicalises header names, so the backend sees `X-Ja3-Fingerprint`,
`X-Ja4-Fingerprint`, `X-Http2-Fingerprint` — compare them case-insensitively.
fingerproxy deliberately does **not** compute JA4H (its README: "Do not do it in
the reverse proxy").

### 1b. The stand for header order: cmd/hcapture

`echo-server` shows the HTTP/2 HEADERS frame but not the HTTP/3 one, and it
cannot serve a page that runs a `fetch` of its own. Hence a stand of ours:

```bash
go run ./cmd/hcapture -auto              # TLS + ALPN h2, the browser starts itself
go run ./cmd/hcapture -auto -h3          # plus QUIC, Chrome is moved onto HTTP/3
go run ./cmd/hcapture -h3                # without a browser: open the address by hand
```

The stand parses HEADERS by hand — HPACK for HTTP/2, our own `internal/qpack` for
HTTP/3 — and prints the names in wire order. The page performs a `fetch`, an XHR
and a link navigation, so one run captures both header sets, the navigational one
and the fetch one. A cookie is set on the first page: its position in the set was
a guess too.

Two traps, each of which cost a run:

- **Chrome reaches `localhost` over `::1`.** A listener bound only to
  `127.0.0.1` receives not one datagram.
- **`--ignore-certificate-errors` does not apply to QUIC.** Chrome sends the
  datagrams and drops the handshake silently. What is needed is
  `--ignore-certificate-errors-spki-list` with the stand key's fingerprint;
  hcapture computes it itself from `capture/certs/tls.crt`.
- **A delta does not inherit its parent's pool.** `curlpro capture
  -based-on chrome-153-windows` writes explicit empty `devices` and
  `client_hints` where the parent has them: a Chrome 154 capture would
  otherwise answer Accept-CH with 153's build. Add the new version to
  `scripts/identities.json` and run `scripts/gen-identities.py`; for a
  profile `scripts/derive-current.py` wrote, the capture replaces it.
- **Any set of hints, and what a page sends with them.** `-accept-ch LIST`
  names the hints the plain page asks for (the eight high-entropy UA hints by
  default), `-critical-ch LIST` those in `Critical-CH` (the same unless
  given), `-permissions-policy` puts a header of that name on every response,
  and `-hintspage` serves a page that makes fetch and XHR with and without
  headers of its own, an image, a script and a stylesheet, a fetch, images and
  frames to d.localhost and e.localhost, then navigates to `/second` and does
  it all again (STAGE45):

  ```bash
  go build -o hcapture.exe ./cmd/hcapture
  ./hcapture.exe -browser ".../new_chrome.exe" -hintspage -accept-ch "device-memory, dpr, rtt, sec-ch-prefers-color-scheme" -json out.json
  ```
- **Nor to the high-entropy client hints.** Chrome answers `Accept-CH` with
  `sec-ch-ua-full-version-list` and the rest only from a secure origin, and a
  certificate waved through by `--ignore-certificate-errors` does not make one:
  three runs got the three low-entropy hints and nothing else. The same
  `--ignore-certificate-errors-spki-list` fixes it, so hcapture now passes it
  on every Chrome run, not only the QUIC one ([STAGE19](STAGE19-RESULTS.md)).

Chrome 152 was captured on both transports with this stand — see
[STAGE16-RESULTS.md](STAGE16-RESULTS.md).

**Capturing from a phone over USB.** `adb reverse tcp:8443 tcp:8443` — and the
phone sees the stand as `localhost`, so the stand's certificate with a localhost
SAN will do, and the browser is brought by a command:

```bash
adb shell am force-stop com.android.chrome
adb shell am start -a android.intent.action.VIEW -p com.android.chrome \
  -d https://localhost:8443/json/detail
```

The browser process has to be killed between samples: otherwise the connection is
reused, every sample gives the same ClientHello, and there is nothing to derive
`permute_extensions` from. `chrome-152-android` and `yandex-26.8-android` were
captured this way.

Two corrections to a profile captured like that. A launch by intent counts to the
browser as a navigation from another site, so the capture contains
`sec-fetch-site: cross-site` and no `sec-fetch-user` — for the profile they must
be brought to a typed-address navigation (`none` and `?1`). And `sec-ch-ua` and
the languages stay as they were on the measuring device.

**HTTP/3 cannot be captured from someone else's device with your own
certificate.** For QUIC Chromium requires the chain to lead to a publicly known
root and does not accept a locally installed CA — that is how it defends itself
against corporate interceptors, which do not speak QUIC. Over TCP the same
certificate passes without complaint, the page opens with a padlock, and QUIC
closes at once:

```
QUIC_SESSION_CLOSED: TLS handshake failure (ENCRYPTION_HANDSHAKE)
46: certificate unknown … CERTIFICATE_VERIFY_FAILED
```

(taken from Yandex Browser 26.8 on a Pixel 7 through `browser://net-export/`.)
On your own machine this is worked around with
`--ignore-certificate-errors-spki-list`, which does not exist on Android. Two
paths remain: a publicly trusted certificate for a name that points at a local
address, or measuring the same browser on a workstation — the HTTP/3 layer is set
by the Chromium version, not by the platform.

Usefully incidental: Chromium remembers a QUIC address that failed and stops
knocking on it for a while (`ALT_SVC_FOUND … "is_broken": true`). The mark is
attached to the host-and-port pair, so the next attempt has to be made on another
port, or the browser will not even send a datagram.

### 2. Point the browser at it

**SNI affects JA4** — this is measured:

| Target | SNI | JA4 |
|---|---|---|
| `https://localhost:8443` | `localhost` | `t13d**15**16h2_8daaf6152771_806a8c22fdea` |
| `https://127.0.0.1:8444` | none | `t13**i**15**15**h2_8daaf6152771_806a8c22fdea` |

Connecting by a bare IP changes `d` to `i` **and** drops the extension count from
16 to 15. The `_b` and `_c` hashes match, because JA4 excludes SNI and ALPN from
the hashed lists.

For byte-exact realism:
```bash
chrome --host-resolver-rules="MAP www.example.com 127.0.0.1:8443" \
       --user-data-dir=/tmp/p1 https://www.example.com
```
(this needs no administrator rights, unlike editing `hosts`)

**At least 5 runs** — see the section on shuffling.

### 3. The raw ClientHello bytes through tshark

```bash
export PATH="$PATH:/c/Program Files/Wireshark"

tshark -i 9 -f "tcp port 443" -a duration:25 -w /tmp/ch.pcapng

tshark -r /tmp/ch.pcapng -Y "tls.handshake.type == 1" \
  -T fields -e tcp.reassembled.data -e tcp.payload \
| awk -F'\t' '{print ($1 != "" ? $1 : $2)}' \
| head -1 | tr -d ':\n' | xxd -r -p > /tmp/ch.bin
```

⚠ **Three pitfalls:**

1. `-e tls.handshake` and `-e tls.record` are of type `FT_NONE` — they print `1`,
   not bytes.
2. **`-e tcp.payload` is wrong for a modern browser.** Measured on Chrome 151:
   the ClientHello is 1766 bytes in one TLS record spread over two TCP segments,
   because the post-quantum key_share `X25519MLKEM768` alone takes ~1216 bytes.
   `tcp.payload` returns only the last segment (366 bytes) — a silent truncation.
   `tcp.reassembled.data` is what is needed.
3. `-E occurrence=a` is **mandatory** when extracting lists, or only the first
   value is printed.

An integrity check: `len(bytes) == 5 + 4 + tls.handshake.length` (verified:
`1766 == 5 + 4 + 1757`).

The bytes begin with `16 0301 06e1 01 0006dd 0303…` — exactly the format
`utls.Fingerprinter` expects; nothing needs trimming.

**Wireshark computes JA3 and JA4 itself** (in a stock 4.4.6, without plugins):
```
tls.handshake.ja3, ja3_full, ja3s, ja3s_full   (since 3.6.0)
tls.handshake.ja4, ja4_r                        (since 4.2.0)
```
`-e tls.handshake.ja4_r` gives the normalised (sorted, GREASE-free) lists of
ciphers, extensions and sigalgs in one line. For building a profile that is the
most convenient form. `ja4_o`/`ja4_ro` and JA4H/S/X/T need the FoxIO plugin
(`ja4.dll` in `plugins\4.4\epan\`).

### 4. HTTP/2 through SSLKEYLOGFILE

The ClientHello is in the clear and always visible — no keys are needed for it.
**But the Akamai fingerprint and the header order live inside the encrypted
stream.**

```bash
export SSLKEYLOGFILE="C:\\Users\\$USERNAME\\AppData\\Local\\Temp\\sslkeys.log"
"/c/Program Files (x86)/Google/Chrome/Application/chrome.exe" --user-data-dir=/tmp/p1 https://…
"/c/Program Files/Mozilla Firefox/firefox.exe" -no-remote -profile /tmp/ffp1 https://…
```
⚠ Chrome must have **no running instance** — otherwise it hands the URL to the
existing process, which never saw the variable. Always a throwaway
`--user-data-dir`. Firefox needs `-no-remote`.

### Chrome for Testing is not a substitute — measured 2026-09-09

The obvious way to automate capture is to download the exact version from
[Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/):
2506 builds are published there, per platform, so "Chrome 153 shipped, capture
it" needs no browser on the machine. It was measured before being trusted, and
it does not hold.

Consumer Chrome 152.0.7977.83 and Chrome for Testing 152.0.7977.82 were captured
on the same machine, the same day, through the same stand. Five runs, three of
CfT and two of consumer, each internally consistent:

```
consumer  t13d1517h2_8daaf6152771_cb7bf5808d99   17 extensions
CfT       t13d1518h2_8daaf6152771_4980c97edce0   18 extensions
```

The lists are identical but for one entry: CfT also sends **`0x12e0`**, which no
consumer Chrome does. It is there in every CfT run and in none of the consumer
runs, so it is not noise.

The consumer capture reproduced `profiles/chrome-152-windows.json` exactly —
the profile shipped in the library, captured weeks earlier. So the stand is
sound and the divergence is the browser's.

A profile built from CfT would therefore carry an extension no real user sends:
not a profile that is one version behind, but one that is confidently wrong,
and wrong in a way that singles out every client using it. **Capture from the
browser people actually run.** Google's own apt/choco/brew channels give exactly
that, and a fresh throwaway user-data-dir does not change the result — the
consumer captures above used one.

Two practical notes from the same session, both of which cost a run:

- **The unpacked browser needs the sandbox to be able to read it.** Files
  extracted by a script inherit the parent directory's ACL, and Chrome fails
  with `Sandbox cannot access executable`, after which the network service
  crashes in a loop and only some of the samples arrive. On Windows:
  `icacls <dir> /grant "*S-1-15-2-1:(OI)(CI)(RX)" /T`. Running with
  `--no-sandbox` would also work and is the wrong fix — it changes the browser
  being measured.
- **A cold browser needs longer than a warm one.** `-dwell` sets how long each
  window stays open; the default of 4 s is enough for an installed browser and
  too short for one just unpacked.

### A consumer Chrome its updater has already fetched — measured 2026-10-29

Chrome's updater downloads a new version while the browser runs and leaves it
beside the old one: `Application\<new version>\` and `new_chrome.exe`, swapped
in when every Chrome window closes. That staged build is the consumer browser,
not Chrome for Testing, and it runs on its own: `-browser
".../Application/new_chrome.exe"` with the throwaway profile `capture` makes
captured Chrome 156.0.8078.73 while the machine's Chrome 155 stayed open and
untouched. The updater hands out only what the machine's rollout cohort has
reached (`Cohort values` in `GoogleUpdater\updater.log`): on that day 156,
while 157 had been stable for a week. `updater.exe --wake --system` asks it at
once; it skips the check when the last one is under its delay.

Edge on the stand's machine does not update: `HKLM\SOFTWARE\Policies\Microsoft\EdgeUpdate`
holds `Update{56EB18F8-…} = 2` (manual only), and the services and tasks that
would do the manual update are disabled — neither `/ua` nor `edge://settings/help`
moves it off 139. That is the machine's setting and stays; Edge profiles past
153 are derived. Opera installs per user from Opera's own mirror
(`get.geo.opera.com/pub/opera/desktop/<version>/win/`, a `.sha256sum` beside
each installer, signed by Opera Norway AS) with `--silent --allusers=0
--installfolder=...` and the switches that keep it from becoming the default,
pinning itself or importing anything; `opera-139-windows` was captured from it.

`curlpro capture` picks the browser from the family in `-name`, so
`-name firefox-154-windows` looks for Firefox and starts it with Firefox's own
switches. An explicit `-browser` still has to agree with the name: a profile
called firefox-154 built from a Chrome connection is not a weaker profile but a
false one, and nothing downstream can tell. Firefox has no equivalent of
`--ignore-certificate-errors`, so `capture` writes the stand's certificate into
each throwaway Firefox profile as an exception (`cert_override.txt`, the
five-field line Firefox writes itself when "Accept the Risk" is clicked; a
three-field one is ignored). Firefox 157 was captured that way, TLS and headers
in one unattended run; before, the headers needed a click per window.

### A Chrome the updater does not offer — measured 2026-11-06

Chrome 157 had been stable for two weeks and the machine's updater still
answered `noupdate` (its cohort had not been reached). Google's enterprise
installer is the same consumer build without the rollout:
`dl.google.com/dl/chrome/install/googlechromestandaloneenterprise.msi` (x86,
the machine's own architecture; Authenticode Google LLC), unpacked without
installing anything. The MSI is a compound file whose large stream is
`UpdaterSetup.exe`; its `B7/UPDATER.PACKED.7Z` resource holds `updater.7z`,
which holds `Offline\…\<version>_chrome_installer.exe` — Chrome's
`mini_installer`, whose `B7/CHROME.PACKED.7Z` holds `chrome.7z` and in it
`Chrome-bin\chrome.exe` with its version folder. Windows' own `tar` reads the
first archive but not LZMA; WinRAR reads them all. `chrome-157-windows` was
captured from `D:\curlPro-stand\chrome-157\Chrome-bin\chrome.exe`
(157.0.8103.39): 156's hello — the 28 trust anchors in the same order, only
the GREASE values and the ECH GREASE length drawn anew — frames, header sets,
and over HTTP/2 and HTTP/1.1 the same subresource and cache requests, header
for header. Chrome 158 was stable on chromiumdash from 2026-11-04 but in an
early rollout: the updater, a fresh install's update check
(`update.googleapis.com/service/update2/json` with version `0.0.0.0`, even
with `targetversionprefix`) and the enterprise MSI all gave 157, so
`chrome-158-*` is derived until it reaches the stand.

That capture also found `curlpro capture` writing every delta without its
hello: the wrapper that declines a parent's pool had a `tls` field of its own
that shadowed the profile's, and only Brave's (no trust anchors) filled it.
The deltas captured before it — Yandex, Brave, Chrome 156, Opera 139 — carry
theirs; a delta's `http2` is now compared without the fields the stand
cannot see (HPACK, DATA framing).

### Chrome 158, Firefox 160 and 161, Opera 141, Brave 1.100 — measured 2026-11-29

**Chrome 158** came from the machine's own updater this time
(158.0.8127.88): 157's hello — the 28 trust anchors in the same order, GREASE
aside — its frames and, over both transports, its subresource and cache
requests header for header, so `chrome-158-windows` is captured and its
macOS and Linux twins stand on it. Chrome 159 went stable on 2026-11-24, but
neither the updater nor the enterprise MSI (dated 2026-11-23) gives it yet:
`chrome-159-windows`, `-macos` and `-android` are derived on the 158 capture.

**Firefox 160 and 161** are Mozilla's installers (`Firefox Setup 160.0.exe`,
`161.0`; sha256 and Authenticode checked), a 7-Zip self-extractor unpacked
with WinRAR and run from `core\firefox.exe` without installing anything.
`curlpro capture -browser …\core\firefox.exe` drives it like the installed one,
and `scripts/ff-stand.py` takes `CURLPRO_FIREFOX` (and `CURLPRO_HCAPTURE`)
for the pages. Both sent 159's hello field for field and 159's header sets.
These were the mirror's `win64/ru` builds, and the Russian build writes
`ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7` where the stand's own en-US Firefox 159
writes `en-US,en;q=0.9`: the capture wrote 160's header order with that
Accept-Language, and since nothing else in it differed from 159's, the order
was dropped and both inherit 159's. A language is a property of the build,
not of the version.

**Firefox re-executes itself on a fresh profile**, so the process `curlpro
capture` launched is gone before the window is up and killing it reaches
nothing: five samples of Firefox 160 left 55 processes running. The driver
now stops every process whose command line names the throwaway profile after
each window, and the run waits for the window open at the moment the samples
are in to be closed before it returns (it used to outlive the command — a
whole browser left running). `ff-stand.py` does the same.

**Opera 141** (141.0.6089.33, 2026-11-27, `Opera_141.0.6089.33_Setup_x64.exe`
from `get.geo.opera.com`) installs without registration, autostart or a
scheduled task with `--silent --copyonly=1 --singleprofile=1 --allusers=0
--launchopera=0 --setdefaultbrowser=0 --installfolder=DIR` (and the shortcut,
statistics and import switches at 0). Its
Chromium is 158 (`158.0.8127.37` in `opera_browser.dll`): Chrome 158's hello,
frames, header sets, resources and cache to the byte, its brands computed as
Chromium computes them.

**Brave 1.100** (1.100.59, Chromium 158; `brave-v1.100.59-win32-x64.zip`)
kept 1.98's traits. Two things were new. To `Accept-CH` for all 21 it now
answers eight hints: the six of 1.98 and `sec-ch-viewport-width` and
`sec-ch-viewport-height` — not the legacy `viewport-width`, so a profile with
no pool answers the viewport names its values carry and no others. Headless
Brave reports its own window (764×435); the profile carries the stand
machine's maximised one, 1920×969, as Chrome's identities do. And its own
cache run puts `Sec-GPC` before `If-None-Match` and `If-Modified-Since` on a
revalidation (1.98's slots were Chrome 156's run). Its fetch and HTTP/1.1
sets are 1.98's — Chrome 158's are Chrome 156's, and Brave's add `Sec-GPC`
after `Accept`.

The capture found `curlpro capture` dropping the parent's order whenever the
browser sent a header the parent never sends: Brave's `Sec-GPC` on Chrome
158 made the orders "disagree", and the stand's order went in whole — without
`cache-control`, `referer`, `if-none-match` and `if-modified-since`. Such a
header now contradicts nothing: it goes in right after the header the
browser sent before it, and the parent's positions stay.

### Yandex Browser and Brave on the desktop — measured 2026-11-03

**Yandex Browser 26.10** (26.10.3.771, Chromium 152.0.7977.771) installs per
user from its own installer and does not take the stand's certificate from
the command line: `--ignore-certificate-errors`, the SPKI list and DevTools'
`Security.setIgnoreCertificateErrors` all leave its own "security threat" page
up, and headless it ignores the URL it is given. What works is the page's own
proceed link ("make an exception for this site", `#proceed-link`), clicked over
DevTools in a throwaway profile — headed, once per host the stand's pages
reach. `scripts/capture-proceed.py` does it: `headers BROWSER OUT.json
[hcapture flags]` builds `cmd/hcapture`, starts it as the stand and drives the
browser to it; `open BROWSER https://localhost:8443/json/detail 5` gives
`curlpro capture -manual` its samples. Nothing outside the throwaway profile is
touched; the machine's certificate store is not a place for a capture to
write. The reload after the exception sends `cache-control: max-age=0`, which
the profile keeps as a slot with no value. The installer adds an autostart
entry (`HKCU\...\Run`, `YandexBrowserAutoLaunch_…`) and a desktop shortcut;
it leaves the default browser as it was.

Yandex's hello is Chrome 152's to the byte. On a machine with CryptoPro CSP it
adds the GOST suites (0xc100–0xc106, 0x0081, 0xff85): a published JA4 of
Yandex has a cipher hash only that set gives, `d95c37398e29`. The stand has no
CryptoPro and will not get one for this, so the GOST variant is not captured;
its order on the wire is not known here.

**Brave 1.98** (1.98.63, Chromium 156.0.8078.80) runs from its portable
archive (`brave-v1.98.63-win32-x64.zip` from the release on GitHub) with a
throwaway profile, and takes the usual flags, so `hcapture -browser` and
`curlpro capture` drive it like Chrome, headless included (`hcapture -headed`
is there for a browser that needs a window, as Yandex does). What sets it
apart from the Chrome it is built on:

- no trust anchors (extension 0xCA34): a delta on Chrome 156 says
  `"trust_anchors": []`, which `curlpro capture` now writes when the hello has
  none and the parent has some;
- `Sec-GPC: 1` right after `Accept`, on every request;
- no `application/signed-exchange;v=b3;q=0.7` in the navigation `Accept`;
- `Accept-Language` farbled: the first language and its base, then a weight
  from `;q=0.5` to `;q=0.9` drawn per site and session
  (`brave_reduce_language_network_delegate_helper.cc`) — two runs of the stand
  showed `ru-RU,ru;q=0.5` and `;q=0.6`; the session writes the site's own;
- to `Accept-CH` six hints of the 21 — arch, platform version, model,
  bitness, WoW64 and the full version list with the builds zeroed.

A delta keeps its parent's header order when the capture agrees with it. The
stand sees one navigation — no cookie, no referer, no revalidation — while the
parent's order was measured on richer pages (STAGE17, STAGE18); writing the
stand's order over it moved the rule-placed slots and dropped `referer`,
`if-modified-since` and `if-none-match`. So when every header the browser sent
stands in the parent's order in the same sequence, the parent's positions are
kept with this capture's values (`sec-ch-ua` names the new major).

The stand measures TLS and HTTP/2. The HTTP/1.1 order, case and `Connection`
header, the fetch set and the WebSocket handshake are measured once per browser
family ([STAGE15](STAGE15-RESULTS.md)) and carried by every profile of it. A
delta (`-based-on`) inherits them from its parent; a full profile takes them from
the newest profile of its family in `-out`, or from the one named in `-sets`
(`-sets none` leaves them empty). Firefox 155 was written without them, and over
HTTP/1.1 — the only protocol some hosts speak — its navigation went out with
`TE: trailers` and without `Connection: keep-alive`.

```bash
tshark -r h2.pcapng -o "tls.keylog_file:$KL" -Y "http2.type==1" \
  -T fields -e http2.header.name                     # the pseudo- and ordinary header order

tshark -2 -r h2.pcapng -o "tls.keylog_file:$KL" -Y 'http2.type==8' \
  -T fields -e http2.window_update.window_size_increment    # -> 15663105
```
⚠ `-2` (two passes) is mandatory for WINDOW_UPDATE, or the output is silently
empty. `-e http2.settings.id` is broken in 4.4.6 — use `-V | grep`.

### 5. A raw TCP listener (the fallback)

Read 5 bytes → check for `0x16`, the legacy version (in practice `0x0301`, **not**
`0x0303`), a 2-byte big-endian length → read exactly that many. A loop over the
length is structurally immune to the segmentation problem.

The handshake will fail (there is no ServerHello) — which does not matter, the
ClientHello is already on the wire. Chrome does **not** retry-downgrade on a clean
reset, so one connection is one clean sample.

### 6. Bytes into a spec

```go
f := &tls.Fingerprinter{AllowBluntMimicry: false, RealPSKResumption: false}
spec, err := f.RawClientHello(raw)      // raw begins with 0x16
```
It is then worth diffing against `utls.UTLSIdToSpec(tls.HelloChrome_133)` — that
shows at once what changed between versions.

### 7. Validation

Replay the spec against `tls.browserleaks.com/tls` and compare `ja3n_hash`, `ja4`
and `akamai_text` with what the real browser produced.

Not against the local echo-server's JA4: its `_c` part changes from connection
to connection for the very same hello (five values in six runs of
chrome-155-windows, 2026-10-10) while the sorted, GREASE-free extension set does
not, so it hashes something that varies per connection (the GREASE codepoints or
the permuted order; which was not looked into). Compare the extension sets there,
or `Session.fingerprint().ja4`, which the library computes itself.

Additionally: `tls.tlsfingerprint.io/api/tls/fingerprints/{norm_hex_id}/exists` —
confirms that such a fingerprint occurs in real traffic at all.

## Browser behaviour that breaks a naive capture

**Extension shuffling (Chrome 110+).** Five consecutive connections:
```
5 different JA3:  d727c155…, b19d37c7…, c6250e25…, 7ec443df…, 638be043…
1 identical JA4:  t13d1516h2_8daaf6152771_806a8c22fdea  (all five)
```
The sorted extension sets are identical. **Never build a profile from a single
Chrome capture — that order is noise.** Firefox does not shuffle; one capture is
enough for it.

**GREASE.** The values observed: `0xCACA, 0x2A2A, 0x9A9A, 0x6A6A, 0x4A4A, 0xBABA,
0xAAAA, 0x3A3A` — the RFC 8701 pattern `0x?A?A`. The values are random, **the
positions are not**: Chrome always puts one GREASE first and one last. It is also
present in the ciphers, supported_groups, supported_versions and key_share.

**The ClientHello length is unstable even with an identical JA4** — GREASE-ECH
(`0xfe0d`) pads in steps of 32 bytes. Only the normalised structure is stable. Do
not "fix" this with `--disable-features=PostQuantumKyber` — a real Chrome does not
send that.

## Checking HTTP/3 on loopback

To run the nine Python HTTP/3 integration tests when public UDP/443 is
unavailable, set `CURLPRO_LIBRARY` to the absolute path of the built shared
library. Set `CURLPRO_TEST_PYTHON` to the Python executable in the environment
with the project's test dependencies (default `python`). From the repository
root, run

```sh
go test -count=1 -tags pythonh3 -v -run '^TestPythonHTTP3$' ./internal/client
```

The Go test starts local DNS, TCP and QUIC listeners and supplies pytest with
a temporary CA. It derives JA4 from the received QUIC Initial packets and
`h3_text` from the HTTP/3 frames and pseudo-headers. It also checks that the
server accepted ECH. A skipped case fails the run. The ordinary network suite
still uses the public endpoints, whose reachability is separate from this check.

The `http3` job in [the test workflow](../.github/workflows/test.yml) runs
these nine cases on every pull request and push to `main` with Python 3.14t
and the Go race detector. A missing Go runner or any failed or skipped case
fails the job.

## Public endpoints

| Endpoint | Status | What it gives |
|---|---|---|
| **`tls.browserleaks.com/json`**, **`/tls`** | ✅ the reference | `ja4, ja4_r, ja4_o, ja4_ro, ja3_hash, ja3_text, ja3n_hash, ja3n_text, akamai_hash, akamai_text`. `/tls` adds a parsed `tls{}` plus the ECH status. **The only source of JA4_o/JA4_ro.** The most specification-faithful JA4 |
| `tls.peet.ws/api/all` | ✅ | The only one that returns **TCP/IP and p0f**. Its JA4 does not zero-pad the counts |
| `tools.scrapfly.io/api/fp/anything` | ✅ h2 only | The **`capture` field = base64(gzip(JSON))**, which unpacks into a ready uTLS `ClientHelloSpec`. The best find — an immediately reproducible spec rather than a hash |
| `tools.scrapfly.io/api/fp/ja3` | ✅ | Its JA3 is comparable with nobody else's (see FINGERPRINT-SPEC.md) |
| `fp.impersonate.pro/api/http2` | ✅ | The most detailed h2 frame breakdown: `settings[], window_updates[], priority, headers_frame.flags[], header_order[]`. There is an `/api/http3`. No JA4 |
| `tls.tlsfingerprint.io/api/client-fingerprint` | ✅ | A full parse plus `num_id/hex_id` and `norm_num_id/norm_hex_id`. ⚠ the `tls.` subdomain specifically — without it, 404 |
| `check.ja3.zone/json` | ⚠ unstable | JA3 and its hash only |
| `ja3er.com` | ❌ **dead** | DNS resolves, TCP :443 and :80 time out. Down since ~2022 |
| `ja4db.com/api/read/` | ❌ | 301 → `ja4db.foxio.io`, the bulk endpoint returns 403, an account is needed |

⚠ On `tls.peet.ws` the paths `/api/http2`, `/api/ja3`, `/api/ja4` and
`/api/request-info` return **HTTP 200 with an HTML 404 body** — checking the
status code will mislead. The working ones are `/api/all`, `/api/tls`,
`/api/clean`.

## What to diff in the Chromium sources

`net/socket/ssl_client_socket_impl.cc` is the primary source:
```cpp
std::string command("ALL:!aPSK:!ECDSA+SHA1:!3DES");
static const uint16_t kVerifyPrefs[] = {
    SSL_SIGN_ML_DSA_44, SSL_SIGN_ML_DSA_65, SSL_SIGN_ML_DSA_87,
    SSL_SIGN_ECDSA_SECP256R1_SHA256, SSL_SIGN_RSA_PSS_RSAE_SHA256, … };
SSL_set_permute_extensions(ssl_.get(), 1);
SSL_CTX_set_grease_enabled(ssl_ctx_.get(), 1);
SSL_set_enable_ech_grease(ssl_.get(), 1);
SSL_set_alps_use_new_codepoint(...);
```
The cipher list is **not in Chromium** — it passes a string and lets BoringSSL
decide the order. A full diff also needs `boringssl/ssl/ssl_cipher.cc` (the
`kCiphers[]` order), `boringssl/ssl/ssl_key_share.cc` plus `net/ssl/ssl_config.cc`
(the groups and key_share — that is where Kyber switched to ML-KEM), and
`net/spdy/spdy_session.cc` plus `net/http/http_network_session.cc` (the H2
SETTINGS and WINDOW_UPDATE).

## Other profile corpora

| Source | TLS | H2 | Header order | By version | Note |
|---|---|---|---|---|---|
| `lexiforest/curl-impersonate` signatures | ✅ | ✅ | ✅ | ✅ | **the best — everything together, machine-readable** |
| `0x676e67/wreq-util` | ✅ | ✅ | ✅ by OS | ✅ | **the widest version coverage** (2026-09-22: Chrome 100–153, Edge to 148, Firefox to 151, Safari to 26.4 with iOS/iPadOS, Opera 116–131, OkHttp) — as Rust source with BoringSSL options, no hashes, no raw hello. **Transcribed** into 238 marked profiles by `scripts/transcribe-wreq.py`: its equivalence claims are used, its options are not |
| `sardanioss/httpcloak` `fingerprint/embedded/*.json` | ❌ since 2026 | ❌ | ✅ | ✅ | was the best schema — the `based_on` delta model — but the embedded presets now hold header order, signature algorithms and trust anchors only (checked 2026-09-22 on Chrome 147–152): the hello and HTTP/2 live in the code |
| `refraction-networking/utls` `u_parrots.go` | ✅ | ❌ | ❌ | ✅ | TLS only, 3526 lines |
| `bogdanfinn/tls-client` | ✅ | ✅ | pseudo only | ✅ | Go structures, lags behind |
| `deedy5/primp` | ✅ | ✅ | ✅ | ✅ | Rust, Chrome 144–153, Edge 144–153, Firefox 140–151, Safari 18.5–26.4, Opera 126–135, has ML-DSA and ECH |
| `tlsfingerprint.io` | ✅ | ❌ | ❌ | labels | 3.37M fingerprints, but **no bulk export** |
| `browserforge` | ❌ | ❌ | ✅ | by name | **zero TLS data** (checked by grep). The header order is by browser name rather than by version. The data moved to `apify/fingerprint-suite` |
| `salesforce/ja3` | hashes | ❌ | ❌ | ❌ | **archived 2025-05-01** |
| FoxIO `ja4plus-mapping.csv` | hashes | ❌ | ❌ | ❌ | 66 rows, 4 of them browsers without versions — useless |

## A client that is a library: okhttp

okhttp needs no browser and no device — a JVM and four jars, and the same stand
in `-manual` mode. The probe, the coordinates and the commands are in
[capture/okhttp/](../capture/okhttp/README.md). Two things it taught that apply
to any non-browser client:

- **SNI is not a given.** SunJSSE sends no `server_name` for a host without a
  dot, so a stand reached as `localhost` yields `t13i…` — JA4's "no SNI" — where
  a deployment yields `t13d…`. Point the client at a dotted name the stand's
  certificate carries (`www.example.com` is in the SAN) and resolve it yourself.
- **A reused client resumes.** The second handshake carries `pre_shared_key`,
  and the capture drops resumed handshakes on purpose. A fresh client is not
  enough when the TLS context is shared: make the `SSLContext` fresh per run.
  To capture the resuming hello itself, `cmd/hcapture -close` closes every
  connection after one response, so each later request of the page opens a
  new one with the ticket; the record carries the raw hello and whether the
  server resumed. `cmd/hcapture -origins` serves a page on `www.a.localhost`
  that reaches its own origin, `api.a.localhost` and `b.localhost` by fetch,
  XHR, navigation and form post — the measurement behind `page=`
  ([STAGE17](STAGE17-RESULTS.md)). The same page first primes five cookies
  on every name, runs every `credentials` mode, a DELETE, four redirect
  chains and a second cross-site form post after 125 s, so one run also
  answers which cookies go where, where `Origin` turns `null` and what the
  preflight carries ([STAGE18](STAGE18-RESULTS.md)); pass `-timeout 170s`,
  and run the stand from the repository root so it finds `capture/certs`.
  HTTP/2 splits `Cookie` into one field per cookie — join them when reading.
  `cmd/hcapture -subres -certs capture/certs-multi` serves a page that loads
  every kind of resource and then fires bursts of parallel first fetches to
  fresh hosts; every record carries the connection it came on (`conn`) and
  when it arrived (`at_ms`), and each connection's life — its SNI, how long,
  who ended it — goes to stderr. `-h1` offers `http/1.1` alone and records
  HTTP/1.1 requests by hand, case and order intact. The certificate must cover
  `*.localhost` and `*.a.localhost`; Firefox trusts it through
  `cert_override.txt` and resolves the names through
  `network.dns.localDomains`, which also switches its HTTP/2 coalescing off.
  `scripts/gen-resources.py PROFILE H2.json H1.json` turns the two captures
  into the profile's `resources` section ([STAGE21](STAGE21-RESULTS.md)).
  `-cache` serves pages whose resources answer with every caching rule — a
  lifetime, `no-cache` with an ETag, `no-store`, a `Last-Modified` alone, a
  stale one, `immutable` — answers a matching validator with 304, reloads a
  page and ends under another top-level site; `scripts/gen-resources.py`
  reads `capture/cache/` for where the validators and a reload's
  `cache-control` go. `-chips` frames `b.localhost` under three top-level
  sites after it set a plain and a `Partitioned` cookie, for which cookies and
  connections each browser keeps per site ([STAGE22](STAGE22-RESULTS.md)).
  Every HTTP/2 record also carries `hpack`: how each field of its header
  block was encoded, in order (`internal/hpackwire`) — `indexed:<n>`, or a
  literal `incremental`/`without`/`never` with its name's source (`:n<idx>`
  or `:new`) and `/H` or `/raw` for Huffman; a table size update is
  `size=<n>`. That is what a decoder throws away and an anti-bot can read;
  `capture/hpack/` holds Chrome 156's and Firefox 159's, and
  `TestTheHeaderBlocksMatchTheBrowsers` holds curlpro's encoder to them.
  Since 2026-12-07 every HTTP/2 record carries `h2_priority` too — the
  HEADERS frame's priority block: `flag` (whether the PRIORITY flag was set)
  and the `weight` (1–256), `depends_on` and `exclusive` — and PRIORITY and
  PRIORITY_UPDATE frames are logged as notes. No stand had recorded the block
  before: `curlpro capture` took the priority from what the echo server
  reports under stream 1, and Firefox's request is on stream 3, so the
  Firefox profiles from 155 went out with fhttp's default — Chrome's 256,
  exclusive — and the earlier ones with one weight for every request (from
  0.41 capture reads the block under the request's own stream, and that
  stream with it). Firefox weighs by the loader (42 a
  document, 22 a fetch, 12 an image, 32 a font), never exclusive; Chrome by
  the urgency of its `priority` header (256 to 110), exclusive. They are the
  profiles' `http2.stream_weights` and `stream_weight_urgency`, and
  `TestStreamPriorityReplaysStand` holds them to `capture/subres/chrome-158-h2.json`
  and `firefox-161-h2.json`. A new capture of either browser goes there too.
  Since 2026-12-08 every HTTP/2 record carries `h2_stream`, the stream the
  request came on, and a connection's first request `h2_opening`: every frame
  the client sent up to and with that request's HEADERS — `type`, `stream`,
  `flags`, a SETTINGS frame's `settings` (`id:value`, in order), a
  WINDOW_UPDATE's `increment`, a `priority` block (`weight` 1–256,
  `depends_on`, `exclusive`). That is the connection's opening whole, where
  the Akamai string keeps part of it: Firefox opens on stream 3 and Chrome on
  stream 1, and no fingerprint string says so — the Firefox profiles opened
  on 1 until an anti-bot refused them for it (issues-6). A SETTINGS ACK
  appears among the frames when the browser read the stand's SETTINGS first;
  comparisons drop it. `session.fingerprint().http2_frames` has the same
  shape, `capture/h2open/` holds Firefox 159.0.1's, Firefox 161.0.1's and
  Chrome 158's `-subres` runs, and `TestTheConnectionOpensAsTheBrowsers` opens
  every one of their connections again with the profile and compares the
  frames. The two Firefox 159.0.1 files were written by the recorder's first
  build, which put a redundant `"flag": true` into each opening priority
  block; the installed Firefox updated itself to 161.0.1 minutes later, so
  they are kept as recorded rather than recorded again.
  `capture/h2open/firefox-159-close.json` is a `-close` run: its fourth
  connection is a retry's — the POST raced a connection the stand was
  closing — and its hello has no `compress_certificate`
  (`tls.retry_omits_cert_compression`, `TestTheRetrysHelloIsTheBrowsers`).
  `capture/anon/` holds `-origins` runs for what a browser keeps apart for
  requests without credentials: Firefox 161.0.1 with and without `-close`,
  Chrome 158 without (its `-close` run stops after the priming round). With
  `-close` every request is a connection, and `resumed` says which of them
  resumed a TLS session: the first without credentials to each name and the
  first credentialed one to the other site under the page did not, in a
  session full of tickets for both names. Without it, `conn` says what shared
  a connection. `internal/client/anon0410_test.go` makes the same requests
  through a session and compares both. One thing the stand cannot show: a
  connection to localhost is up before Firefox hands it the request, which
  makes it "experienced" at once, and Firefox lets a request ride a
  connection of the other credentials kind only when that one is
  experienced. For that, run Firefox against a real host with its own log
  on — `MOZ_LOG=timestamp,sync,nsHttp:5`, `MOZ_LOG_FILE=…`, a local page
  whose script fetches the host with `credentials` `include` and `omit` two
  seconds apart — and read `GetOrCreateConnectionEntry`, `DispatchTransaction`
  (`isHttp2=0` is a request handed over before the handshake) and
  `is coalescing h2/3 an/onymous connections`.
  Firefox ran headless against the stand started without `-auto`, from a
  throwaway profile with the stand's `cert_override.txt` line and
  `-extra-cookies hmid=0123456789abcd,h20=0123456789abcdef,hlong=…`: crumbs of
  19, 20 and 40 bytes beside `hc=1`, which show where it stops never-indexing.

The provider decides the ClientHello. On Android that is Conscrypt; on the JVM,
SunJSSE unless Conscrypt is installed as a provider. Both were captured, and the
profiles are named for the provider, not for a platform nobody measured on.

## Firefox on the subresource and cache pages

`cmd/hcapture` launches Chrome by itself. Firefox needs the stand's
certificate trusted for every name the pages use and those names kept local:
`scripts/ff-stand.py` writes both into a throwaway profile (`cert_override.txt`,
one five-field line per name; `network.dns.localDomains`), starts `hcapture`
without a browser, runs Firefox headless at the page and closes it after.
Firefox 158's four runs (`capture/subres/firefox-158-*`,
`capture/cache/firefox-158-*`) were taken that way on 2026-10-26, and Firefox
161's on 2026-11-29 from an unpacked installer (`CURLPRO_FIREFOX` names its
`firefox.exe`; `CURLPRO_HCAPTURE` a stand built elsewhere): 159's requests,
header for header, with the Russian build's `Accept-Language`.

    go build -o hcapture.exe ./cmd/hcapture
    python scripts/ff-stand.py subres h2 firefox-158-h2.json
    python scripts/ff-stand.py cache h1 firefox-158-cache-h1.json 40

## ECH: `cmd/echstand`

What a browser sends with Encrypted Client Hello, outer and inner. The stand is
a DNS-over-HTTPS server that publishes an HTTPS record for `ech-stand.test`
(the name as an explicit target on its port, `alpn` h2 and an ECH configuration
it generates) and a TLS server holding that configuration's key. It keeps the
outer ClientHello of every connection, opens the inner one with HPKE over
ClientHelloOuterAAD (RFC 9849, 5.2), expands what `ech_outer_extensions`
compressed and writes outer, encoded inner and inner as hex.

    go run ./cmd/echstand -auto -json ech-chrome.json [-netlog netlog.json]
    go run ./cmd/echstand -json ech-ours.json   # then a client with dns= at -doh

`-auto` points the installed Chrome at it through the throwaway profile's own
Local State (`dns_over_https.mode: secure`, `templates`), so nothing about the
system's DNS changes; `-netlog` keeps Chrome's net log, which shows what its
resolver took from the record and the SSL configuration it connected with.
Chrome 155.0.8059.85 there, 2026-10-26: outer SNI the public name, payload 144
on a first connection and 304 on a resumed one (the PSK in the inner hello
only), the inner hello BoringSSL's — and the client's matched it field for
field. Two things the stand taught: a record on `_PORT._https.host` must name
the host as its target, or Chrome leaves it unused; and Chrome's DoH request is
`user-agent: Chrome`, `accept-language: *`, `accept-encoding: identity`,
`priority: u=4, i`.

Firefox asks DNS through TRR, not through a Local State: `scripts/ff-echstand.py`
writes a throwaway profile with TRR in mode 3 on the stand's DoH server,
`allow-rfc1918` (the stand answers 127.0.0.1), `confirmationNS: skip` (it does
not answer the confirmation query) and `cert_override.txt` lines with flags `MU`
for the stand's `.test` names and its DoH address — the certificate names
`localhost`, and `.localhost` names never reach TRR. Firefox 159.0 there,
2026-10-29: real ECH, accepted, the inner hello NSS's — the outer's every cipher
suite, the inner marker first, the name and `supported_versions` with TLS 1.3
alone, the rest in `ech_outer_extensions`; the PSK, on a resumed connection, last
and in the inner hello only. The stand now also keeps every DoH query (`doh` in
the JSON: method, query bytes, header names), which showed both browsers putting
the query in one form — ID 0, OPT 4096, padding to 128, Firefox adding a no-address
Client Subnet — and Firefox asking with a GET; the header order of its TRR request
is in `MOZ_LOG=nsHttp:5` (`MOZ_LOG_FILE` beside it):

    python scripts/ff-echstand.py ff-ech.json 40 [-max-name 64]

QUIC: `-quic` takes QUIC on the same port with the same ECH key, offers `h3` in
the record, records the hello each handshake was answered with (the inner one,
expanded, when ECH was accepted) and closes the connection, so that the
browser falls back to TCP and the run ends. Chrome's QUIC takes a certificate of
no known root only for a host in `--origin-to-force-quic-on`
(`ProofVerifierChromium`), which the stand passes, and only when the name
matches — `-own-cert` serves a certificate made for the stand's names. Chrome
156.0.8078.73 there, 2026-10-29: ECH accepted on every QUIC connection, the inner
hello BoringSSL's with `supported_versions` compressed:

    go run ./cmd/echstand -quic -own-cert -browser .../new_chrome.exe -json ech-quic.json

`-close` closes the connection after every response, so the favicon comes on a
new connection that resumes — how the resumed inner hello (the PSK last, the
outer without one) was measured on Chrome 156.

