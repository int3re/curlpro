"""Write the presets for the browser versions current on 2026-09-26 and
2026-10-10 that this project could not capture yet, as deltas on captured
twins, marked.

Every profile written here carries ``source.kind = "derived"``: its ClientHello,
HTTP/2 frames and header sets are a captured twin's, and only what published
facts establish is changed — the User-Agent, the brand list (computed as
Chromium computes it, scripts/chromium_brands.py), and for Chrome the identity
pool (scripts/gen-identities.py, run afterwards). ``capabilities()["measured"]``
is False for them and the audit says so; ``list_profiles(measured=True)``
leaves them out. Each is to be replaced by a live capture the day its browser
is on the stand (docs/CAPTURE.md).

The evidence, read on 2026-09-26:

- Chrome 154 went stable on 2026-09-22 (chromiumdash: 154.0.8037.57/.58 for
  Windows and Mac, .57 for Linux). Its TLS is not measured: Chrome 153 added an
  extension (0xca34) where 152 had none, so a major can change the hello. The
  installed Chrome here is 153.0.8010.54.
- Edge 154 stable is 154.0.4258.37 (edgeupdates.microsoft.com, 2026-09-24),
  built on Chromium 154; it stands on the derived Chrome 154, as edge-153 does
  on chrome-153.
- Opera 136.0.6008.52 (2026-09-24) is built on Chromium 152.0.7977.130
  (blogs.opera.com/desktop/2026/09/opera-136-0-6008-52-stable-update/): it
  stands on the captured Chrome 152.
- Safari 27 shipped with iOS 27.0 and macOS 27.0 on 2026-09-14. A real iOS 27.0
  Safari string (github.com/openwrt/uhttpd/issues/42, 2026-09-21) keeps the OS
  token frozen at 18_7 with Version/27.0. The macOS string is assumed in the
  form every Safari since 14 sends (Intel Mac OS X 10_15_7), not seen.

Added on 2026-10-10:

- Chrome 155 for Windows is captured (155.0.8059.39, ``curlpro capture``):
  its ClientHello, HTTP/2 frames and header order are Chrome 153's, the
  User-Agent and the brands aside, and the brands it sent are exactly what
  scripts/chromium_brands.py computes for 155. So Chrome 155 for macOS and
  Linux stand on their 153 twins with 155's User-Agent and brands.
- Chrome 156 went stable on 2026-10-07 (chromiumdash: 156.0.8078.12, Windows)
  while the Chrome here is 155: it stands on the captured chrome-155-windows,
  and its macOS and Linux twins on the 153 ones. Three majors in a row kept
  the hello; that is evidence, not a measurement of 156.

Revised on 2026-10-26:

- Chrome 155 turned JPEG XL on (kJXLImageFormat, enabled by default from 155):
  image/jxl leads the Accept of every navigation, frame and image, as the
  captured Chrome 155 shows (capture/subres/chrome-155-*). Chrome 155 and 156
  for macOS and Linux therefore stand on the captured chrome-155-windows rather
  than on their 153 twins, with their own platform, User-Agent and brands —
  what a twin changes (the hello, the frames and the header sets come from
  BoringSSL and the network stack, not from the OS: every Chrome/Edge and
  Linux/macOS pair the corpus holds agrees).

Added on 2026-11-03:

- Yandex Browser 26.10 for Windows is captured (26.10.3.771 on Chromium
  152.0.7977.771: Chrome 152's hello to the byte, Yandex's brands and build).
  Real strings of 26.10 seen in traffic (useragents.io) put it on Chromium 152
  on macOS and Linux as well (``Chrome/152.0.0.0 YaBrowser/26.10.0.0``), so
  its macOS and Linux twins stand on the Windows capture with their own
  platform and User-Agent. Yandex for iPhone is WebKit — the string carries
  Safari's AppleWebKit/605.1.15 and Version/ tokens — so it stands on the
  captured Safari 26 for iOS with Yandex's own User-Agent, whose shape the
  same traffic shows: the real iOS version in three parts, not Safari's
  frozen 18_7, and YaBrowser/<build>.10 SA/3.

Added on 2026-11-29:

- Chrome 158 for Windows is captured (158.0.8127.88, the machine's updater):
  157's hello — the 28 trust anchors in the same order, GREASE aside — its
  frames, header sets, resources and cache, request for request. Its macOS
  and Linux twins stand on that capture now.
- Chrome 159 went stable on 2026-11-24 (chromiumdash, Stable: 159.0.8154.33
  and .34 for Windows and Mac, .33 for Android; Linux still 158.0.8127.88).
  Neither the updater nor the enterprise installer (dated 2026-11-23) gives
  it yet, so 159 stands on the captured chrome-158-windows. Linux 159 followed in December.
- Edge 158.0.4370.45 is the stable release of 2026-11-27 (edgeupdates), on
  Chromium 158: it stands on the captured chrome-158-windows.
- Opera 141.0.6089.33 (2026-11-27, Chromium 158.0.8127.37) is captured on
  Windows and sent Chrome 158's hello, frames, header sets, resources and
  cache to the byte; its macOS twin stands on chrome-158-macos.

Added on 2026-12-08 (no Mac or iPhone on the stand; the User-Agent strings
are real ones seen in traffic, useragents.io):

- Firefox 155 to 161 for macOS on the Windows captures of the same version:
  NSS and Gecko's HTTP/2 do not differ by platform, the User-Agent does
  (``Intel Mac OS X 10.15``, frozen by Firefox whatever the Mac).
- Safari 27, checked against curl-impersonate's safari270 and safari270_ios
  signatures (2026-12-07): macOS 27 is the captured safari-26.0.1-macos with
  zstd in Accept-Encoding (safari-27-macos, and safari-27.2-macos with a real
  27.2 string); iOS 27 sends macOS Safari's hello, not iOS 26's, and an
  Upgrade-Insecure-Requests after Accept-Encoding — safari-27-ios carries
  that hello and that header, and an iOS 27 pool (gen-identities.py),
  Version/27.0, 27.0.1 and 27.2 seen.
- Chrome, Firefox and Edge on the iPhone — crios-159-ios, fxios-162-ios,
  edgios-158-ios — on safari-27-ios: on iOS every browser is WebKit on the
  system's network stack, so the hello and the frames are Safari's; the
  names are the User-Agent tokens, so the library takes WebKit's behaviour
  from the chain rather than Blink's or Gecko's.

Run: ``python scripts/derive-current.py`` then ``python scripts/gen-identities.py``
and ``python scripts/gen-safari-fetch.py``.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILES = ROOT / "profiles"
sys.path.insert(0, str(ROOT / "scripts"))
from chrome_releases import ANDROID_RELEASES  # noqa: E402
from chromium_brands import sec_ch_ua  # noqa: E402

DATE = "2026-09-26"
DATE_1010 = "2026-10-10"
DATE_1026 = "2026-10-26"
DATE_1029 = "2026-10-29"
DATE_1103 = "2026-11-03"
DATE_1106 = "2026-11-06"
DATE_1129 = "2026-11-29"
DATE_1208 = "2026-12-08"
PLATFORM = {"windows": '"Windows"', "macos": '"macOS"', "linux": '"Linux"', "android": '"Android"'}

WIN = "Windows NT 10.0; Win64; x64"
MAC = "Macintosh; Intel Mac OS X 10_15_7"
LINUX = "X11; Linux x86_64"


def chrome_ua(platform: str, major: int, extra: str = "") -> str:
    return (f"Mozilla/5.0 ({platform}) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Chrome/{major}.0.0.0 Safari/537.36{extra}")


def android_ua(major: int, device: str = "Android 10; K") -> str:
    """Chrome on Android's reduced string: every phone says Android 10; K."""
    return (f"Mozilla/5.0 (Linux; {device}) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Chrome/{major}.0.0.0 Mobile Safari/537.36")


CHROME_155_NOTE = ("Derived, not captured: Chrome 155 was captured on Windows (155.0.8059.39 and .40, "
                   "2026-10-10 and 2026-10-26), and this {os} twin stands on that capture — its "
                   "ClientHello, HTTP/2 frames, header sets and resources, image/jxl in Accept included — "
                   "with {os}'s sec-ch-ua-platform and User-Agent and 155's brands, computed as Chromium "
                   "computes them. Replace with a capture from {os}.")
CHROME_156_NOTE = ("Derived, not captured: Chrome 156 was captured on Windows (156.0.8078.73, "
                   "2026-10-29: the same hello, frames, header sets and resources as 155), and this {os} "
                   "twin stands on that capture with {os}'s sec-ch-ua-platform and User-Agent and 156's "
                   "brands, computed as Chromium computes them. Replace with a capture from {os}.")
CHROME_156_ANDROID_NOTE = (
    "Derived, not captured: Chrome 156 for Android went stable on 2026-10-07 (chromiumdash, Stable, "
    "Android: 156.0.8078.25 to .74), and no phone is on the stand. Chrome 152 for Android, captured on a "
    "Pixel 7 (STAGE16), sent Chrome 152 for Windows's hello — the same suites, extensions, groups, "
    "signature algorithms and trust anchors — and the same frames and header sets but for the platform, "
    "so this profile stands on the captured chrome-156-windows: its hello (28 trust anchors, sorted), "
    "frames, header sets and resources, image/jxl in Accept included (kJXLImageFormat is enabled by "
    "default from 155, and the decoder is built on every platform), with Android's reduced User-Agent, "
    "sec-ch-ua-mobile ?1, sec-ch-ua-platform \"Android\" and 156's brands. The hints go out in the "
    "steady-state order of the desktop capture. Replace with a capture from a phone.")
CHROME_157_NOTE = ("Derived, not captured: Chrome 157 was captured on Windows (157.0.8103.39, "
                   "2026-11-06: the same hello, frames, header sets, resources and cache behaviour as 156), "
                   "and this {os} twin stands on that capture with {os}'s sec-ch-ua-platform and User-Agent "
                   "and 157's brands, computed as Chromium computes them. Replace with a capture from {os}.")
CHROME_158_NOTE = ("Derived, not captured: Chrome 158 was captured on Windows (158.0.8127.88, "
                   "2026-11-29: the same hello, frames, header sets, resources and cache behaviour as 157), "
                   "and this {os} twin stands on that capture with {os}'s sec-ch-ua-platform and User-Agent "
                   "and 158's brands, computed as Chromium computes them. Replace with a capture from {os}.")
CHROME_159_NOTE = ("Derived, not captured: Chrome 159 went stable on 2026-11-24 (chromiumdash, Stable: "
                   "159.0.8154.33 and .34), and neither the stand's updater nor Google's enterprise installer "
                   "(dated 2026-11-23) gives it yet. The ClientHello, HTTP/2 frames, header sets and resources "
                   "are the captured chrome-158-windows's{os}; the User-Agent and the brand list are 159's, the "
                   "brands computed as Chromium computes them. Chrome 153 to 158 sent the same hello, which is "
                   "evidence, not a measurement: replace with a capture when Chrome 159 is on the stand.")
CHROME_159_ANDROID_NOTE = (
    "Derived, not captured: Chrome 159 for Android went stable on 2026-11-24 (chromiumdash, Stable, "
    "Android: 159.0.8154.18 and .33), and no phone is on the stand. Chrome 152 for Android, captured on a "
    "Pixel 7 (STAGE16), sent Chrome 152 for Windows's hello — the same suites, extensions, groups, "
    "signature algorithms and trust anchors — and the same frames and header sets but for the platform, "
    "so this profile stands on the captured chrome-158-windows (the newest Chrome on the stand): its hello, "
    "frames, header sets and resources, with Android's reduced User-Agent, sec-ch-ua-mobile ?1, "
    "sec-ch-ua-platform \"Android\" and 159's brands. Replace with a capture from a phone.")

CHROME_NOTE = ("Derived, not captured: Chrome 154 went stable on 2026-09-22 (chromiumdash, Stable: "
               "154.0.8037.57/.58), and the Chrome on this project's stand is still 153. The ClientHello, "
               "HTTP/2 frames and header sets are {base}'s; the User-Agent and the brand list are 154's, the "
               "brands computed as Chromium computes them. Chrome 153 added a TLS extension 152 lacked, so a "
               "major can change the hello: replace with a capture when Chrome 154 is on the stand.")

YANDEX_NOTE = ("Derived, not captured: Yandex Browser 26.10 runs on Chromium 152 on {os} as on Windows — a "
               "real {os} string of it seen in traffic (useragents.io, 2026-11-03) says Chrome/152.0.0.0 "
               "YaBrowser/26.10.0.0 — and this twin stands on the captured yandex-26.10-windows (26.10.3.771, "
               "2026-11-03): its ClientHello (Chrome 152's, the 32 trust anchors), HTTP/2 frames, header sets "
               "and resources, with {os}'s User-Agent and sec-ch-ua-platform. The hints are the Windows "
               "capture's but for the platform, the architecture and the machine (gen-identities.py): the "
               "build and the brands are Yandex's on Windows, 26.10.3.771, and whether {os} runs the same "
               "build number is not known here. Replace with a capture from {os}.")
YANDEX_IOS_NOTE = (
    "Derived, not captured: Yandex Browser for iPhone is built on WebKit — its string carries Safari's "
    "AppleWebKit/605.1.15 and Version/ tokens — so the ClientHello, HTTP/2 frames and header sets are "
    "those of the captured safari-26-ios, iOS's own network stack: taken on that evidence, not measured. "
    "The User-Agent is Yandex's own, as seen in traffic (useragents.io, 2026-11-03): the real iOS version "
    "in three parts (iPhone OS 26_6_2, where Safari freezes 18_7), Version/ the major with .0, then "
    "YaBrowser/<build>.10 SA/3. The pool (gen-identities.py) draws an iOS 26 version and one of the four "
    "26.10 builds seen (26.10.0.1738, 26.10.1.984, 26.10.3.674, 26.10.4.504); about four in ten of the "
    "strings seen also carry CriOS/152.0.7977.<build> before YaBrowser, which the pool leaves out. Yandex "
    "on iOS 18 sends iOS 18's hello and is not this profile. Replace with a capture from an iPhone.")

FIREFOX_MACOS_NOTE = (
    "Derived, not captured: Firefox {v} was captured on Windows (firefox-{v}-windows), and NSS and Gecko's "
    "HTTP/2 are built the same on every desktop, so this macOS twin carries that capture's hello, frames, "
    "header sets and resources under the macOS User-Agent — Intel Mac OS X 10.15, which Firefox writes on "
    "every Mac, Apple silicon included (strings seen in traffic, useragents.io, 2026-12-08). Replace with "
    "a capture from a Mac.")
SAFARI27_MACOS_NOTE = (
    "Derived, not captured here: Safari {v} {date}. curl-impersonate's safari270 signature (macOS 27.0, "
    "2026-12-07, its partial format) matches the captured safari-26.0.1-macos field for field — the "
    "ClientHello's suites, extensions, groups and algorithms, the HTTP/2 SETTINGS, window and pseudo-header "
    "order, the header order — but for Accept-Encoding, which gained zstd; this profile stands on that "
    "capture with zstd added. The User-Agent is a real Safari {v} string seen in traffic (useragents.io, "
    "2026-12-08). Replace with a capture from a Mac.")
SAFARI27_H3_NOTE = (
    " HTTP/3: SETTINGS 1:16383 and 7:100 with a GREASE setting, the pseudo-headers m,s,a,p and the QUIC "
    "transport parameters in the order sent ({tps}) are curl-impersonate's {sig} signature's (the GREASE "
    "frame this library sends with a GREASE setting is not in the signature); the QUIC "
    "ClientHello is the one BoringSSL builds from this hello's configuration, as QUIC needs TLS 1.3 — the "
    "TLS 1.2 suites, extended_master_secret, renegotiation_info, ec_point_formats and 1.2 itself drop out, "
    "the session ID is empty, ALPN offers h3, quic_transport_parameters sits after supported_versions — "
    "not a capture; the Initial packet around it is framed in one CRYPTO frame (the firefox116 parrot), "
    "not measured either.")
# Safari 27's HTTP/3 (curl-impersonate's signatures, 2026-12-07). 15 is
# initial_source_connection_id, which the QUIC stack fills; 0xff080808,
# which only the iPhone sends, goes out with the byte it carries.
SAFARI27_H3 = {
    "settings": [{"id": 1, "value": 16383}, {"id": 7, "value": 100}],
    "settings_order": [1, 7],
    "pseudo_order": [":method", ":scheme", ":authority", ":path"],
    "send_grease_frame": True,
}
SAFARI27_TPS = {
    "macos": [(9, 8), (14, 64), (15, b""), (1, 300000), (4, 16777216), (5, 2097152), (6, 2097152),
              (7, 2097152)],
    "ios": [(9, 8), (14, 64), (15, b""), (4, 16777216), (5, 2097152), (6, 2097152), (7, 2097152),
            (0xFF080808, b"\x09")],
}
SAFARI27_SIG = {"macos": "safari270", "ios": "safari270_ios"}
IOS_APP_NOTE = (
    "Derived, not captured: {app}. On iOS every browser is WebKit on the system's network stack (App Store "
    "rule 2.5.6), so the ClientHello, HTTP/2 frames and header sets are Safari's on iOS 27 (safari-27-ios: "
    "macOS Safari's hello, as curl-impersonate's iOS 27 signature shows); the "
    "User-Agent is a real string seen in traffic (useragents.io, 2026-12-08): {ua}. What the app adds to "
    "WebKit's headers, if anything, is not known here: replace with a capture from an iPhone.")

PLAN = [
    # (name, based_on, user agent, sec-ch-ua or None, source from, note)
    ("chrome-154-windows", "chrome-153-windows", chrome_ua(WIN, 154), sec_ch_ua(154, "Google Chrome", 154),
     "https://chromiumdash.appspot.com/releases?platform=Windows", CHROME_NOTE.format(base="chrome-153-windows")),
    ("chrome-154-macos", "chrome-153-macos", chrome_ua(MAC, 154), sec_ch_ua(154, "Google Chrome", 154),
     "https://chromiumdash.appspot.com/releases?platform=Mac", CHROME_NOTE.format(base="chrome-153-macos")),
    ("chrome-154-linux", "chrome-153-linux", chrome_ua(LINUX, 154), sec_ch_ua(154, "Google Chrome", 154),
     "https://chromiumdash.appspot.com/releases?platform=Linux", CHROME_NOTE.format(base="chrome-153-linux")),
    ("edge-154-windows", "chrome-154-windows", chrome_ua(WIN, 154, " Edg/154.0.0.0"),
     sec_ch_ua(154, "Microsoft Edge", 154), "https://edgeupdates.microsoft.com/api/products",
     "Derived, not captured: Edge 154.0.4258.37 is the stable release of 2026-09-24, on Chromium 154. "
     "It stands on the derived chrome-154-windows as edge-153-windows stands on chrome-153-windows: "
     "Chrome's hello and frames, Edge's User-Agent and brands. No identity pool: Edge writes its own "
     "build next to Chromium's in the full-version list, and Chromium's is not published."),
    ("opera-136-windows", "chrome-152-windows", chrome_ua(WIN, 152, " OPR/136.0.0.0"),
     sec_ch_ua(152, "Opera", 136), "https://blogs.opera.com/desktop/2026/09/opera-136-0-6008-52-stable-update/",
     "Derived, not captured: Opera 136.0.6008.52 (2026-09-24) is built on Chromium 152.0.7977.130, so "
     "it stands on the captured Chrome 152 — its hello, frames and header sets — with Opera's "
     "User-Agent and brands. That Opera's TLS equals its Chromium's is what wreq-util claims for "
     "every Opera it describes; it was not measured here."),
    ("opera-136-macos", "chrome-152-macos", chrome_ua(MAC, 152, " OPR/136.0.0.0"),
     sec_ch_ua(152, "Opera", 136), "https://blogs.opera.com/desktop/2026/09/opera-136-0-6008-52-stable-update/",
     "Derived, not captured: Opera 136.0.6008.52 (2026-09-24) on Chromium 152.0.7977.130, standing on "
     "Chrome 152 for macOS with Opera's User-Agent and brands; Opera's own TLS was not measured."),
    ("chrome-155-macos", "chrome-155-windows", chrome_ua(MAC, 155), sec_ch_ua(155, "Google Chrome", 155),
     "https://chromiumdash.appspot.com/releases?platform=Mac",
     CHROME_155_NOTE.format(os="macOS"), DATE_1026),
    ("chrome-155-linux", "chrome-155-windows", chrome_ua(LINUX, 155), sec_ch_ua(155, "Google Chrome", 155),
     "https://chromiumdash.appspot.com/releases?platform=Linux",
     CHROME_155_NOTE.format(os="Linux"), DATE_1026),
    ("chrome-156-macos", "chrome-156-windows", chrome_ua(MAC, 156), sec_ch_ua(156, "Google Chrome", 156),
     "https://chromiumdash.appspot.com/releases?platform=Mac",
     CHROME_156_NOTE.format(os="macOS"), DATE_1029),
    ("chrome-156-linux", "chrome-156-windows", chrome_ua(LINUX, 156), sec_ch_ua(156, "Google Chrome", 156),
     "https://chromiumdash.appspot.com/releases?platform=Linux",
     CHROME_156_NOTE.format(os="Linux"), DATE_1029),
    ("chrome-156-android", "chrome-156-windows", android_ua(156), sec_ch_ua(156, "Google Chrome", 156),
     "https://chromiumdash.appspot.com/releases?platform=Android", CHROME_156_ANDROID_NOTE, DATE_1029),
    # chrome-157-windows is captured (2026-11-06); its twins stand on it.
    ("chrome-157-macos", "chrome-157-windows", chrome_ua(MAC, 157), sec_ch_ua(157, "Google Chrome", 157),
     "https://chromiumdash.appspot.com/releases?platform=Mac",
     CHROME_157_NOTE.format(os="macOS"), DATE_1106),
    ("chrome-157-linux", "chrome-157-windows", chrome_ua(LINUX, 157), sec_ch_ua(157, "Google Chrome", 157),
     "https://chromiumdash.appspot.com/releases?platform=Linux",
     CHROME_157_NOTE.format(os="Linux"), DATE_1106),
    # chrome-158-windows is captured (2026-11-29); its twins stand on it.
    ("chrome-158-macos", "chrome-158-windows", chrome_ua(MAC, 158), sec_ch_ua(158, "Google Chrome", 158),
     "https://chromiumdash.appspot.com/releases?platform=Mac",
     CHROME_158_NOTE.format(os="macOS"), DATE_1129),
    ("chrome-158-linux", "chrome-158-windows", chrome_ua(LINUX, 158), sec_ch_ua(158, "Google Chrome", 158),
     "https://chromiumdash.appspot.com/releases?platform=Linux",
     CHROME_158_NOTE.format(os="Linux"), DATE_1129),
    ("chrome-159-windows", "chrome-158-windows", chrome_ua(WIN, 159), sec_ch_ua(159, "Google Chrome", 159),
     "https://chromiumdash.appspot.com/releases?platform=Windows",
     CHROME_159_NOTE.format(os=""), DATE_1129),
    ("chrome-159-macos", "chrome-158-windows", chrome_ua(MAC, 159), sec_ch_ua(159, "Google Chrome", 159),
     "https://chromiumdash.appspot.com/releases?platform=Mac",
     CHROME_159_NOTE.format(os=", with macOS's sec-ch-ua-platform"), DATE_1129),
    ("chrome-159-android", "chrome-158-windows", android_ua(159), sec_ch_ua(159, "Google Chrome", 159),
     "https://chromiumdash.appspot.com/releases?platform=Android", CHROME_159_ANDROID_NOTE, DATE_1129),
    ("edge-156-windows", "chrome-156-windows", chrome_ua(WIN, 156, " Edg/156.0.0.0"),
     sec_ch_ua(156, "Microsoft Edge", 156), "https://edgeupdates.microsoft.com/api/products",
     "Derived, not captured: Edge 156.0.4314.50 is the stable release of 2026-10-28, on Chromium 156. "
     "It stands on the captured chrome-156-windows as edge-153-windows stands on chrome-153-windows: "
     "Chrome's hello and frames, Edge's User-Agent and brands. The stand's Edge is 139 and its updates "
     "are switched off on that machine by policy. No identity pool: Edge writes its own build next to "
     "Chromium's in the full-version list.", DATE_1029),
    ("edge-158-windows", "chrome-158-windows", chrome_ua(WIN, 158, " Edg/158.0.0.0"),
     sec_ch_ua(158, "Microsoft Edge", 158), "https://edgeupdates.microsoft.com/api/products",
     "Derived, not captured: Edge 158.0.4370.45 is the stable release of 2026-11-27, on Chromium 158. "
     "It stands on the captured chrome-158-windows as edge-153-windows stands on chrome-153-windows: "
     "Chrome's hello and frames, Edge's User-Agent and brands. The stand's Edge is 139 and its updates "
     "are switched off on that machine by policy. No identity pool: Edge writes its own build next to "
     "Chromium's in the full-version list.", DATE_1129),
    ("opera-139-macos", "chrome-155-macos", chrome_ua(MAC, 155, " OPR/139.0.0.0"),
     sec_ch_ua(155, "Opera", 139), "https://get.geo.opera.com/pub/opera/desktop/139.0.6053.15/",
     "Derived, not captured: Opera 139.0.6053.15 (2026-10-27) was captured on Windows "
     "(opera-139-windows, 2026-10-29) and sent Chrome 155's hello, frames, header sets and resources "
     "to the byte but for its User-Agent and brands; this macOS twin stands on Chrome 155 for macOS "
     "with Opera's User-Agent and brands.", DATE_1029),
    ("opera-141-macos", "chrome-158-macos", chrome_ua(MAC, 158, " OPR/141.0.0.0"),
     sec_ch_ua(158, "Opera", 141), "https://get.geo.opera.com/pub/opera/desktop/141.0.6089.33/",
     "Derived, not captured: Opera 141.0.6089.33 (2026-11-27, Chromium 158) was captured on Windows "
     "(opera-141-windows, 2026-11-29) and sent Chrome 158's hello, frames, header sets, resources and "
     "cache to the byte but for its User-Agent and brands; this macOS twin stands on Chrome 158 for "
     "macOS with Opera's User-Agent and brands.", DATE_1129),
    ("safari-27-ios", "safari-26-ios",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "Version/27.0 Mobile/15E148 Safari/604.1", None, "https://github.com/lexiforest/curl-impersonate/blob/71b5a036cb/tests/signatures/safari270_ios.yaml",
     "Derived, not captured here: Safari 27 shipped with iOS 27.0 on 2026-09-14. curl-impersonate's "
     "safari270_ios signature (2026-12-07, its partial format: no GREASE positions, no key shares) shows "
     "iOS 27 sending macOS Safari's hello — the TLS 1.3 suites 1302, 1303, 1301, X25519MLKEM768 first, no "
     "session_ticket and no padding — where iOS 26.0 sent its own; that hello is taken from the captured "
     "safari-26.0.1-macos, which matches the signature field for field, as do its HTTP/2 SETTINGS, window "
     "and pseudo-header order. The header set is safari-26-ios's with Upgrade-Insecure-Requests: 1 after "
     "Accept-Encoding on a navigation, as the signature has it (one sample). The User-Agent is a real "
     "iOS 27.0 Safari string (OS frozen at 18_7). Replace with a capture from an iPhone on iOS 27.",
     DATE_1208, {"tls_from": "safari-26.0.1-macos",
                  "insert_after": [("accept-encoding", "upgrade-insecure-requests", "1")], "h3": "ios"}),
    ("safari-27-macos", "safari-26.0.1-macos",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "Version/27.0 Safari/605.1.15", None, "https://github.com/lexiforest/curl-impersonate/blob/71b5a036cb/tests/signatures/safari270.yaml",
     SAFARI27_MACOS_NOTE.format(v="27.0", date="shipped for macOS 27, 26 and 15 on 2026-09-14"),
     DATE_1208, {"set": {"accept-encoding": "gzip, deflate, br, zstd"}, "h3": "macos"}),
    ("yandex-26.10-macos", "yandex-26.10-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/152.0.0.0 YaBrowser/26.10.0.0 Safari/537.36", None,
     "https://useragents.io/explore/browsers/types/browser/maker/yandex-llc-0b6", YANDEX_NOTE.format(os="macOS"), DATE_1103),
    ("yandex-26.10-linux", "yandex-26.10-windows",
     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/152.0.0.0 YaBrowser/26.10.0.0 Safari/537.36", None,
     "https://useragents.io/explore/browsers/types/browser/maker/yandex-llc-0b6", YANDEX_NOTE.format(os="Linux"), DATE_1103),
    ("yandex-26.10-ios", "safari-26-ios",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 26_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "Version/26.0 YaBrowser/26.10.3.674.10 SA/3 Mobile/15E148 Safari/604.1", None,
     "https://useragents.io/explore/browsers/types/browser/maker/yandex-llc-0b6", YANDEX_IOS_NOTE, DATE_1103),
    ("firefox-155-macos", "firefox-155-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:155.0) Gecko/20100101 Firefox/155.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=155), DATE_1208),
    ("firefox-156-macos", "firefox-156-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:156.0) Gecko/20100101 Firefox/156.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=156), DATE_1208),
    ("firefox-157-macos", "firefox-157-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:157.0) Gecko/20100101 Firefox/157.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=157), DATE_1208),
    ("firefox-158-macos", "firefox-158-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:158.0) Gecko/20100101 Firefox/158.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=158), DATE_1208),
    ("firefox-159-macos", "firefox-159-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=159), DATE_1208),
    ("firefox-160-macos", "firefox-160-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:160.0) Gecko/20100101 Firefox/160.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=160), DATE_1208),
    ("firefox-161-macos", "firefox-161-windows",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:161.0) Gecko/20100101 Firefox/161.0", None,
     "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757", FIREFOX_MACOS_NOTE.format(v=161), DATE_1208),
    ("safari-27.2-macos", "safari-26.0.1-macos",
     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "Version/27.2 Safari/605.1.15", None, "https://github.com/lexiforest/curl-impersonate/blob/71b5a036cb/tests/signatures/safari270.yaml",
     SAFARI27_MACOS_NOTE.format(v="27.2", date="shipped on 2026-10-26, for macOS Golden Gate 27.2 and as an "
                                           "update for Tahoe and Sequoia (support.apple.com/en-us/100100)"),
     DATE_1208, {"set": {"accept-encoding": "gzip, deflate, br, zstd"}, "h3": "macos"}),
    ("crios-159-ios", "safari-27-ios",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "CriOS/159.0.8154.57 Mobile/15E148 Safari/604.1", None, "https://useragents.io/explore/browsers/types/browser/maker/google-inc-f3d",
     IOS_APP_NOTE.format(app="Chrome 159 for iOS (159.0.8154.57, chromiumdash, 2026-12-02)",
                         ua="the real iOS version in three parts and the full CriOS build — not frozen "
                            "as Safari's is")
     + " Its pool draws the iOS 27 versions (gen-identities.py).", DATE_1208),
    ("fxios-162-ios", "safari-27-ios",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "FxiOS/162.0 Mobile/15E148 Safari/604.1", None, "https://useragents.io/explore/browsers/types/browser/maker/mozilla-foundation-757",
     IOS_APP_NOTE.format(app="Firefox 162 for iOS (firefox-v162.0, 2026-12-04, github.com/mozilla-mobile/firefox-ios)",
                         ua="the OS frozen at 18_7 as Safari 26 and 27 write it, and FxiOS/162.0")
     + " Nothing in the string varies by iPhone, so it has no pool.", DATE_1208),
    ("edgios-158-ios", "safari-27-ios",
     "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "EdgiOS/158.0.4370.61 Version/27.0 Mobile/15E148 Safari/604.1", None, "https://useragents.io/explore/browsers/types/browser/maker/apple-inc-b93",
     IOS_APP_NOTE.format(app="Edge 158 for iOS",
                         ua="the real iOS version, the full EdgiOS build and Version/ the iOS major with .0")
     + " Its pool draws the iOS 27 versions under both builds seen (gen-identities.py).", DATE_1208),
]


# Release evidence is kept next to each preset. Inheriting the transport is
# an approximation even where the upstream release specifies the UA exactly.
DATE_1214 = "2026-12-14"
CHROME_RELEASES = "https://chromereleases.googleblog.com/2026/"


def derive(name: str, base: str, ua: str, url: str, evidence: str,
           brands: str | None = None, **extra) -> None:
    note = (f"{evidence} Transport and unmeasured behaviour inherited from {base}. "
            "No original client capture for this preset.")
    PLAN.append((name, base, ua, brands, url, note, DATE_1214, extra))


def firefox(major: int, os: str, esr: bool = False) -> None:
    release = "153.9.0" if esr else f"{major}.0"
    slug = "android/" if os == "android" else ""
    platform = {"windows": WIN, "macos": "Macintosh; Intel Mac OS X 10.15",
                "linux": LINUX, "android": "Android 16; Mobile"}[os]
    trail = f"{major}.0" if slug else "20100101"
    ua = f"Mozilla/5.0 ({platform}; rv:{major}.0) Gecko/{trail} Firefox/{major}.0"
    # 155 is the nearest captured Firefox after the 153 ESR branch point.
    parent = 155 if esr else min(major, 161)
    label = "153-esr" if esr else str(major)
    derive(f"firefox-{label}-{os}", f"firefox-{parent}-windows", ua,
           f"https://www.firefox.com/en-US/firefox/{slug}{release}/releasenotes/",
           f"Firefox {release}. Platform and version follow MDN's Firefox UA reference.")


def mobile_chrome(major: int) -> None:
    build, page = ANDROID_RELEASES[major]
    channel = "Early Stable" if major == 160 else "Stable"
    derive(f"chrome-{major}-android", f"chrome-{min(major, 158)}-windows", android_ua(major),
           CHROME_RELEASES + page, f"Chrome for Android {build} ({channel}), reduced mobile UA.",
           sec_ch_ua(major, "Google Chrome", major))


# P0
derive("chrome-159-linux", "chrome-158-windows", chrome_ua(LINUX, 159),
       CHROME_RELEASES + "12/stable-channel-update-for-desktop_01009249016.html",
       "Chrome 159.0.8154.58 for Linux.", sec_ch_ua(159, "Google Chrome", 159))
for os_name, platform in (("windows", WIN), ("macos", MAC)):
    derive(f"chrome-160-{os_name}", "chrome-158-windows", chrome_ua(platform, 160),
           CHROME_RELEASES + "12/", "Chrome 160.0.8195.19/.20 Early Stable.",
           sec_ch_ua(160, "Google Chrome", 160))
mobile_chrome(160)
for system in ("windows", "macos", "linux", "android"):
    firefox(162, system)
derive("yandex-26.11-windows", "yandex-26.10-windows",
       chrome_ua(WIN, 152).replace(" Safari/", " YaBrowser/26.11.0.0 Safari/"),
       "https://everyversion.net/yandex-browser/yandex-browser-old-versions.html",
       "Installed build 26.11.2.1267. Assumes the previous Chromium 152 engine and brand layout.",
       '"Chromium";v="152", "Not?A_Brand";v="24", "YaBrowser";v="26.11", "Yowser";v="2.5"')

# P1
for version in sorted(ANDROID_RELEASES.keys() - {160}):
    mobile_chrome(version)
for version in range(158, 162):
    firefox(version, "android")
derive("edge-158-android", "chrome-158-windows", android_ua(158) + " EdgA/158.0.4370.61",
       "https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-mobile-stable-channel",
       "Edge Mobile Stable 158.0.4370.61. Assumes matching Chromium major and EdgA token.",
       sec_ch_ua(158, "Microsoft Edge", 158))
derive("opera-100-android", "chrome-149-windows", android_ua(149) + " OPR/100.0.0.0",
       "https://blogs.opera.com/mobile/2026/07/opera-for-android-just-turned-100/",
       "Opera 100 on Chromium 149. Only major versions are represented.", sec_ch_ua(149, "Opera", 100))

IPAD = "Mozilla/5.0 (iPad; CPU OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)"
IPHONE = IPAD.replace("iPad; CPU OS", "iPhone; CPU iPhone OS")
derive("safari-27-ipados", "safari-27-ios", IPAD + " Version/27.0 Mobile/15E148 Safari/604.1",
       "https://developer.apple.com/documentation/safari-release-notes/safari-27-release-notes",
       "iPad mobile view. Assumes the frozen OS token of safari-26.2-ipados.")
for version, api, parent in (("4.12", 14, "4.12"), ("5.0", 15, "5.5"), ("5.5", 16, "5.5")):
    derive(f"okhttp-{version}-android{api}", f"okhttp-{parent}-conscrypt", f"okhttp/{version}.0",
           f"https://repo.maven.apache.org/maven2/com/squareup/okhttp3/okhttp/{version}.0/",
           f"OkHttp {version}.0 on Android {api} is a compatibility scenario. "
           "The JVM Conscrypt provider approximates Android TLS. The OS version is a test assumption.")


# Additional mobile engines
for form in ("android", "tablet"):
    ua = android_ua(143).replace("Chrome/", "SamsungBrowser/30.0 Chrome/")
    if form == "tablet":
        ua = ua.replace(" Mobile", "")
    derive(f"samsung-30-{form}", "chrome-143-windows", ua,
           "https://developer.samsung.com/browser/user-agent-string-format.html",
           "Samsung Browser 30 on Chromium 143. Phone or small Android tablet in mobile view. "
           "Client hints are approximations.", sec_ch_ua(143, "Samsung Internet", 30),
           platform="android", mobile="?1" if form == "android" else "?0")
for version in (158, 159):
    ua = android_ua(version, "Android 10; K; wv").replace("Chrome/", "Version/4.0 Chrome/")
    derive(f"webview-{version}-android", f"chrome-{version}-windows", ua,
           "https://android-developers.googleblog.com/2024/12/user-agent-reduction-on-android-webview.html",
           "Android 17 WebView UA reduction. Assumes the corresponding Chromium release "
           "and no app-specific headers.", sec_ch_ua(version, "Android WebView", version))
for platform, prefix in (("ios", IPHONE), ("ipados", IPAD)):
    derive(f"wkwebview-27-{platform}", "safari-27-ios", prefix + " Mobile/15E148",
           "https://developer.apple.com/documentation/webkit/wkwebview",
           "WebKit mobile view on OS 27. Assumes no application suffix or custom UA, "
           "omits Safari's Version and Safari tokens.")

# Chromium browsers and Brave for iOS
BRAVE_RELEASE = "https://github.com/brave/brave-browser/releases/tag/v1.100.60"
for system, platform in (("macos", MAC), ("linux", LINUX), ("android", None)):
    ua = chrome_ua(platform, 158) if platform else android_ua(158)
    derive(f"brave-1.100-{system}", "brave-1.100-windows", ua, BRAVE_RELEASE,
           "Brave 1.100.60 on Chromium 158. Assumes Windows brand policy.",
           sec_ch_ua(158, "Brave", 158))
derive("brave-1.100-ios", "safari-27-ios", IPHONE + " Version/27.0 Mobile/15E148 Safari/604.1",
       BRAVE_RELEASE, "Brave iOS 1.100.60. Assumes Safari-compatible identification on iOS 27.")
for system, platform in (("windows", WIN), ("macos", MAC), ("linux", LINUX), ("android", None)):
    ua = chrome_ua(platform, 156) if platform else android_ua(156)
    page = "desktop/minor-update-six-8-3/" if platform else "android/minor-update6-android-8-3/"
    derive(f"vivaldi-8.3-{system}", "chrome-156-windows", ua, "https://vivaldi.com/blog/" + page,
           "Vivaldi 8.3 on Chromium 156. Assumes the optional Vivaldi brand setting "
           "(help.vivaldi.com/desktop/miscellaneous/user-agent-brand-masking/).",
           sec_ch_ua(156, "Vivaldi", "8.3"))

for system in ("windows", "macos", "linux"):
    firefox(153, system, esr=True)
for version in range(158, 162):
    firefox(version, "linux")


def load(name: str) -> dict:
    return json.loads((PROFILES / f"{name}.json").read_text(encoding="utf-8"))


def resolved_order(name: str) -> list[dict]:
    while name:
        d = load(name)
        order = (d.get("headers") or {}).get("order")
        if order:
            return [dict(h) for h in order]
        name = d.get("based_on")
    raise SystemExit(f"no header order in the chain of {name}")


def resolved_tls(name: str) -> dict:
    """The nearest tls section in a profile's chain that carries a hello."""
    while name:
        d = load(name)
        t = d.get("tls") or {}
        if t.get("raw_client_hello") or t.get("extensions"):
            return t
        name = d.get("based_on")
    raise SystemExit(f"no hello in the chain of {name}")


def quic_varint(v: int) -> bytes:
    """A QUIC variable-length integer (RFC 9000, 16)."""
    for n, top in ((1, 0x00), (2, 0x40), (4, 0x80), (8, 0xC0)):
        if v < 1 << (8 * n - 2):
            return (v | top << (8 * n - 8)).to_bytes(n, "big")
    raise ValueError(v)


def quic_hello(tls: dict, tps: list) -> str:
    """The QUIC ClientHello BoringSSL builds from a TCP hello's configuration.

    ``tls`` is a hello in the schema's declarative form (the corpus's
    Safari). QUIC needs TLS 1.3, so BoringSSL raises the minimum version
    (ssl_versions.cc) and leaves out what it offers only below 1.3: the
    TLS 1.2 suites (handshake_client.cc), extended_master_secret,
    renegotiation_info, ec_point_formats and session_ticket (extensions.cc),
    and 1.2 in supported_versions; there is no middlebox compatibility mode,
    so the session ID is empty. ALPN offers h3, and quic_transport_parameters
    (57) goes where BoringSSL's extension table has it: after
    supported_versions, before compress_certificate. The rest — GREASE, the
    groups, the key shares, the algorithms — is the TCP hello's, in its order.
    Key shares, the random and GREASE values are placeholders that uTLS draws
    per connection. Returned as cmd/quiccapture writes a capture: the
    handshake message.
    """
    import base64
    import struct

    def grease(v: int) -> bool:
        return v & 0x0F0F == 0x0A0A

    def u16s(vs: list[int]) -> bytes:
        return b"".join(struct.pack(">H", v) for v in vs)

    def ext(t: int, data: bytes) -> bytes:
        return struct.pack(">HH", t, len(data)) + data

    share = {29: 32, 23: 65, 24: 97, 25: 133, 4588: 1216}
    tp = b"".join(quic_varint(i) + quic_varint(len(v)) + v if isinstance(v, bytes)
                  else quic_varint(i) + quic_varint(len(quic_varint(v))) + quic_varint(v) for i, v in tps)
    if tls.get("raw_client_hello") or not tls.get("extensions"):
        raise SystemExit("quic_hello reads the declarative form")
    exts, greases = b"", 0
    for e in tls["extensions"]:
        t = e["type"]
        if t == "GREASE":
            # BoringSSL's two: the first empty, the last one byte.
            exts += ext(0x0A0A, b"" if greases == 0 else b"\x00")
            greases += 1
        elif t == "server_name":
            host = b"localhost"
            exts += ext(0, struct.pack(">HBH", len(host) + 3, 0, len(host)) + host)
        elif t in ("extended_master_secret", "renegotiation_info", "ec_point_formats", "session_ticket",
                   "padding"):
            continue
        elif t == "supported_groups":
            exts += ext(10, struct.pack(">H", 2 * len(e["groups"])) + u16s(e["groups"]))
        elif t == "application_layer_protocol_negotiation":
            exts += ext(16, struct.pack(">H", 3) + b"\x02h3")
        elif t == "status_request":
            exts += ext(5, b"\x01\x00\x00\x00\x00")
        elif t == "signature_algorithms":
            exts += ext(13, struct.pack(">H", 2 * len(e["algorithms"])) + u16s(e["algorithms"]))
        elif t == "signed_certificate_timestamp":
            exts += ext(18, b"")
        elif t == "key_share":
            ks = b"".join(struct.pack(">HH", g, 1 if grease(g) else share[g]) + bytes(1 if grease(g) else share[g])
                          for g in e["groups"])
            exts += ext(51, struct.pack(">H", len(ks)) + ks)
        elif t == "psk_key_exchange_modes":
            modes = base64.b64decode(e["modes"])
            exts += ext(45, bytes([len(modes)]) + modes)
        elif t == "supported_versions":
            vs = [v for v in e["versions"] if grease(v) or v >= 0x0304]
            exts += ext(43, bytes([2 * len(vs)]) + u16s(vs))
            exts += ext(57, tp)
        elif t == "compress_certificate":
            exts += ext(27, bytes([2 * len(e["algorithms"])]) + u16s(e["algorithms"]))
        else:
            raise SystemExit(f"quic_hello: no encoding for {t}")
    suites = [s for s in tls["cipher_suites"] if grease(s) or s >> 8 == 0x13]
    out = (b"\x03\x03" + bytes(32) + b"\x00" + struct.pack(">H", 2 * len(suites)) + u16s(suites)
           + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    return base64.b64encode(b"\x01" + len(out).to_bytes(3, "big") + out).decode()


def resolved_trust_anchors(name: str) -> list[str] | None:
    while name:
        d = load(name)
        ids = (d.get("tls") or {}).get("trust_anchors")
        if ids:
            return list(ids)
        name = d.get("based_on")
    return None


def relative_oid(s: str) -> bytes:
    out = bytearray()
    for arc in (int(a) for a in s.split(".")):
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out += bytes(reversed(chunk))
    return bytes(out)


def chrome_major(name: str) -> int | None:
    m = re.match(r"chrome-(\d+)-", name)
    return int(m.group(1)) if m else None


# From 154 Chromium sorts the trust_anchors list bytewise before encoding it
# (942bda4, "Sort TAI list", first in 154.0.8031.0); up to 153 it went out in
# an order drawn once per browser process (an absl::flat_hash_set). A Chrome 154+ derived on a 153 capture
# therefore carries the capture's list sorted — Chrome 155's capture shows
# exactly that order.
TAI_SORTED_NOTE = (" The trust_anchors list goes out sorted bytewise, as Chromium sends it from 154 "
                   "(942bda4); the set is the capture's, Chrome's root store being unchanged since 153.")


def main() -> int:
    check = "--check" in sys.argv
    drift = False
    for name, base, ua, brands, src, note, *rest in PLAN:
        date = rest[:1]
        extra = rest[1] if len(rest) > 1 else {}
        order = resolved_order(base)
        for k, v in (extra.get("set") or {}).items():
            for h in order:
                if h["key"].lower() == k:
                    h["value"] = v
        for after, k, v in extra.get("insert_after") or []:
            at = next(i for i, h in enumerate(order) if h["key"].lower() == after)
            order.insert(at + 1, {"key": k, "value": v})
        os_name = extra.get("platform", name.rsplit("-", 1)[-1])
        platform = PLATFORM.get(os_name) if brands or name.startswith("yandex-") else None
        for h in order:
            k = h["key"].lower()
            if k == "sec-ch-ua" and brands:
                h["value"] = brands
            elif k == "user-agent" and h.get("value"):
                h["value"] = ua
            elif k == "sec-ch-ua-platform" and platform and h.get("value"):
                h["value"] = platform
            elif k == "sec-ch-ua-mobile" and os_name == "android" and h.get("value"):
                h["value"] = extra.get("mobile", "?1")
        want = {
            "name": name,
            "based_on": base,
            "source": {"kind": "derived", "from": src, "date": date[0] if date else DATE,
                       "path": "scripts/derive-current.py",
                       "note": note},
            "headers": {"user_agent": ua, "order": order},
        }
        if name.startswith("chrome-") and name.endswith("-android"):
            # A chosen phone goes into the string, as on chrome-152-android
            # (the owner's decision; a stock Chrome sends the reduced one).
            want["headers"] = {"user_agent": ua, "user_agent_template": android_ua(
                chrome_major(name), "Android {android}; {model}"), "order": order}
        if extra.get("tls_from"):
            # The hello of another capture, whole: a delta's own hello takes
            # nothing of its parent's (profile.go, merge).
            want["tls"] = resolved_tls(extra["tls_from"])
            want = {k: want[k] for k in ("name", "based_on", "source", "tls", "headers")}
        major, base_major = chrome_major(name), chrome_major(base)
        if major and base_major and major >= 154 > base_major:
            ids = resolved_trust_anchors(base)
            if ids:
                want["tls"] = {"trust_anchors": sorted(ids, key=relative_oid)}
                want["source"]["note"] += TAI_SORTED_NOTE
                want = {k: want[k] for k in ("name", "based_on", "source", "tls", "headers")}
        if extra.get("h3"):
            hello = resolved_tls(extra.get("tls_from") or base)
            tps = SAFARI27_TPS[extra["h3"]]
            want["http3"] = SAFARI27_H3
            want["quic"] = {"parrot": "firefox116", "raw_client_hello": quic_hello(hello, tps)}
            want["source"]["note"] += SAFARI27_H3_NOTE.format(
                sig=SAFARI27_SIG[extra["h3"]],
                tps=", ".join((f"{i:#x}" if i > 0xFFFF else str(i)) + ":"
                              + ((v.hex() or "auto") if isinstance(v, bytes) else str(v)) for i, v in tps))
        path = PROFILES / f"{name}.json"
        if path.exists():
            have = load(name)
            # The generators own devices, client hints and fetch sets.
            kept = {k: v for k, v in have.items() if k in ("devices", "device_kind", "client_hints", "fetch")}
            want.update(kept)
            # ... and the User-Agent template of an iOS pool.
            tpl = (have.get("headers") or {}).get("user_agent_template")
            if tpl and "user_agent_template" not in want["headers"]:
                want["headers"]["user_agent_template"] = tpl
            if have == want:
                continue
            if check:
                print(f"{name}: differs from the plan", file=sys.stderr)
                drift = True
                continue
        elif check:
            print(f"{name}: missing", file=sys.stderr)
            drift = True
            continue
        path.write_text(json.dumps(want, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"{name}: written on {base}")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
