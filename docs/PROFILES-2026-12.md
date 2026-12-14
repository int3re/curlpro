# Profile additions on 2026-12-14

All 50 additions have an individual [BrowserLeaks](https://tls.browserleaks.com/json)
observation of curlPro traffic. A second read-only run matched all 50 and
25 ancestors. The three OkHttp 4.12 profiles also passed a separate check
after the first HTTP/2 stream was corrected. Previous baselines were left intact.

The 50 records contain **10 distinct JA4 values** and **12 distinct combinations
of JA4, JA3N and Akamai**. Platforms and versions can share the same transport.
The User-Agent in a baseline comes from the profile. The oracle supplies the
fingerprints. These observations test curlPro's reproducibility. Only direct
client captures provide evidence of the original client's transport.

## Five original client captures

The Windows stand collected five fresh connections per profile with
`curlpro capture -manual -samples 5 -sets none`. Clients requested
`/json/detail` over HTTPS on loopback with HTTP/2 enabled. A second stand,
`cmd/hcapture`, recorded the frames below independently. The scope was TLS
and HTTP/2. These libraries have no captured HTTP/1.1 or browser fetch sets.

| Profile | Client and runtime | Independent HTTP/2 recording |
|---|---|---|
| `httpclient-21-jdk` | Temurin 21.0.11, new java.net.http.HttpClient in each JVM | [5 connections](../capture/h2open/jdk-21-h2.json) |
| `httpx-0.28.1-python314` | CPython 3.14.6, OpenSSL 3.5.7, HTTPX 0.28.1, h2 4.4.1, fresh SSL context and client per request | [5 connections](../capture/h2open/httpx-0.28.1-h2.json) |
| `nethttp-1.27-go` | Go 1.27.0, net/http, new transport per request with ForceAttemptHTTP2 | [5 connections](../capture/h2open/nethttp-1.27-h2.json) |
| `okhttp-4.12-jvm` | OkHttp 4.12.0, Temurin 21.0.11, SunJSSE | [connections 1–3](../capture/h2open/okhttp-4.12-h2.json) |
| `okhttp-4.12-conscrypt` | OkHttp 4.12.0, Temurin 21.0.11, Conscrypt 2.7.0 | [connections 4–6](../capture/h2open/okhttp-4.12-h2.json) |

OkHttp used [Probe.java](../capture/okhttp/Probe.java), Okio 3.6.0 and
Kotlin stdlib 1.9.10. The JVM capture used `probe.localhost` for SNI.
Both providers opened their first request on stream 3, which the echo
server cannot infer from a HEADERS frame without priority information.
[Regression tests](../python/tests/test_library_captures.py) compare the
first stream, settings, window increment and header order with the recordings.

## 45 derived profiles

Each entry links to its profile, supporting reference and measured curlPro
baseline. The parent supplies the transport. The source documents the
release, UA format or software component used for the approximation. Each
JSON file records the assumptions in `source.note`. Rebuild with
[derive-current.py](../scripts/derive-current.py), then run the device,
identity and Safari fetch generators.

Chrome 160 is Early Stable. Firefox ESR 153.9 uses the nearest available
post-branch capture, Firefox 155. The Android versions assigned to OkHttp
are compatibility scenarios based on JVM Conscrypt. The Yandex 26.11.2.1267
installation produced no usable browser samples. Its Chromium version is
assumed from 26.10. Brave on iOS uses the Safari 27 identification. WebView
and WKWebView assume no application-specific overrides.

### P0 · 9 profiles

| Profile | Parent | Reference | Observation |
|---|---|---|---|
| [`chrome-159-linux`](../profiles/chrome-159-linux.json) | `chrome-158-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/12/stable-channel-update-for-desktop_01009249016.html) | [baseline](../reference/baselines/chrome-159-linux.json) |
| [`chrome-160-windows`](../profiles/chrome-160-windows.json) | `chrome-158-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/12/) | [baseline](../reference/baselines/chrome-160-windows.json) |
| [`chrome-160-macos`](../profiles/chrome-160-macos.json) | `chrome-158-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/12/) | [baseline](../reference/baselines/chrome-160-macos.json) |
| [`chrome-160-android`](../profiles/chrome-160-android.json) | `chrome-158-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/12/chrome-for-android-update_0928879914.html) | [baseline](../reference/baselines/chrome-160-android.json) |
| [`firefox-162-windows`](../profiles/firefox-162-windows.json) | `firefox-161-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/162.0/releasenotes/) | [baseline](../reference/baselines/firefox-162-windows.json) |
| [`firefox-162-macos`](../profiles/firefox-162-macos.json) | `firefox-161-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/162.0/releasenotes/) | [baseline](../reference/baselines/firefox-162-macos.json) |
| [`firefox-162-linux`](../profiles/firefox-162-linux.json) | `firefox-161-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/162.0/releasenotes/) | [baseline](../reference/baselines/firefox-162-linux.json) |
| [`firefox-162-android`](../profiles/firefox-162-android.json) | `firefox-161-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/android/162.0/releasenotes/) | [baseline](../reference/baselines/firefox-162-android.json) |
| [`yandex-26.11-windows`](../profiles/yandex-26.11-windows.json) | `yandex-26.10-windows` | [everyversion.net](https://everyversion.net/yandex-browser/yandex-browser-old-versions.html) | [baseline](../reference/baselines/yandex-26.11-windows.json) |

### P1 · 15 mobile profiles

| Profile | Parent | Reference | Observation |
|---|---|---|---|
| [`chrome-153-android`](../profiles/chrome-153-android.json) | `chrome-153-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/09/chrome-for-android-update_01729269728.html) | [baseline](../reference/baselines/chrome-153-android.json) |
| [`chrome-154-android`](../profiles/chrome-154-android.json) | `chrome-154-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/09/chrome-for-android-update_0557044394.html) | [baseline](../reference/baselines/chrome-154-android.json) |
| [`chrome-155-android`](../profiles/chrome-155-android.json) | `chrome-155-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/10/chrome-for-android-update_01360129943.html) | [baseline](../reference/baselines/chrome-155-android.json) |
| [`chrome-157-android`](../profiles/chrome-157-android.json) | `chrome-157-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/11/chrome-for-android-update.html) | [baseline](../reference/baselines/chrome-157-android.json) |
| [`chrome-158-android`](../profiles/chrome-158-android.json) | `chrome-158-windows` | [chromereleases.googleblog.com](https://chromereleases.googleblog.com/2026/11/chrome-for-android-update_0411169060.html) | [baseline](../reference/baselines/chrome-158-android.json) |
| [`firefox-158-android`](../profiles/firefox-158-android.json) | `firefox-158-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/android/158.0/releasenotes/) | [baseline](../reference/baselines/firefox-158-android.json) |
| [`firefox-159-android`](../profiles/firefox-159-android.json) | `firefox-159-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/android/159.0/releasenotes/) | [baseline](../reference/baselines/firefox-159-android.json) |
| [`firefox-160-android`](../profiles/firefox-160-android.json) | `firefox-160-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/android/160.0/releasenotes/) | [baseline](../reference/baselines/firefox-160-android.json) |
| [`firefox-161-android`](../profiles/firefox-161-android.json) | `firefox-161-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/android/161.0/releasenotes/) | [baseline](../reference/baselines/firefox-161-android.json) |
| [`edge-158-android`](../profiles/edge-158-android.json) | `chrome-158-windows` | [learn.microsoft.com](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-mobile-stable-channel) | [baseline](../reference/baselines/edge-158-android.json) |
| [`opera-100-android`](../profiles/opera-100-android.json) | `chrome-149-windows` | [blogs.opera.com](https://blogs.opera.com/mobile/2026/07/opera-for-android-just-turned-100/) | [baseline](../reference/baselines/opera-100-android.json) |
| [`safari-27-ipados`](../profiles/safari-27-ipados.json) | `safari-27-ios` | [developer.apple.com](https://developer.apple.com/documentation/safari-release-notes/safari-27-release-notes) | [baseline](../reference/baselines/safari-27-ipados.json) |
| [`okhttp-4.12-android14`](../profiles/okhttp-4.12-android14.json) | `okhttp-4.12-conscrypt` | [repo.maven.apache.org](https://repo.maven.apache.org/maven2/com/squareup/okhttp3/okhttp/4.12.0/) | [baseline](../reference/baselines/okhttp-4.12-android14.json) |
| [`okhttp-5.0-android15`](../profiles/okhttp-5.0-android15.json) | `okhttp-5.5-conscrypt` | [repo.maven.apache.org](https://repo.maven.apache.org/maven2/com/squareup/okhttp3/okhttp/5.0.0/) | [baseline](../reference/baselines/okhttp-5.0-android15.json) |
| [`okhttp-5.5-android16`](../profiles/okhttp-5.5-android16.json) | `okhttp-5.5-conscrypt` | [repo.maven.apache.org](https://repo.maven.apache.org/maven2/com/squareup/okhttp3/okhttp/5.5.0/) | [baseline](../reference/baselines/okhttp-5.5-android16.json) |

### Samsung and embedded browsers

| Profile | Parent | Reference | Observation |
|---|---|---|---|
| [`samsung-30-android`](../profiles/samsung-30-android.json) | `chrome-143-windows` | [developer.samsung.com](https://developer.samsung.com/browser/user-agent-string-format.html) | [baseline](../reference/baselines/samsung-30-android.json) |
| [`samsung-30-tablet`](../profiles/samsung-30-tablet.json) | `chrome-143-windows` | [developer.samsung.com](https://developer.samsung.com/browser/user-agent-string-format.html) | [baseline](../reference/baselines/samsung-30-tablet.json) |
| [`webview-158-android`](../profiles/webview-158-android.json) | `chrome-158-windows` | [android-developers.googleblog.com](https://android-developers.googleblog.com/2024/12/user-agent-reduction-on-android-webview.html) | [baseline](../reference/baselines/webview-158-android.json) |
| [`webview-159-android`](../profiles/webview-159-android.json) | `chrome-159-windows` | [android-developers.googleblog.com](https://android-developers.googleblog.com/2024/12/user-agent-reduction-on-android-webview.html) | [baseline](../reference/baselines/webview-159-android.json) |
| [`wkwebview-27-ios`](../profiles/wkwebview-27-ios.json) | `safari-27-ios` | [developer.apple.com](https://developer.apple.com/documentation/webkit/wkwebview) | [baseline](../reference/baselines/wkwebview-27-ios.json) |
| [`wkwebview-27-ipados`](../profiles/wkwebview-27-ipados.json) | `safari-27-ios` | [developer.apple.com](https://developer.apple.com/documentation/webkit/wkwebview) | [baseline](../reference/baselines/wkwebview-27-ipados.json) |

### Brave and Vivaldi

| Profile | Parent | Reference | Observation |
|---|---|---|---|
| [`brave-1.100-macos`](../profiles/brave-1.100-macos.json) | `brave-1.100-windows` | [github.com](https://github.com/brave/brave-browser/releases/tag/v1.100.60) | [baseline](../reference/baselines/brave-1.100-macos.json) |
| [`brave-1.100-linux`](../profiles/brave-1.100-linux.json) | `brave-1.100-windows` | [github.com](https://github.com/brave/brave-browser/releases/tag/v1.100.60) | [baseline](../reference/baselines/brave-1.100-linux.json) |
| [`brave-1.100-android`](../profiles/brave-1.100-android.json) | `brave-1.100-windows` | [github.com](https://github.com/brave/brave-browser/releases/tag/v1.100.60) | [baseline](../reference/baselines/brave-1.100-android.json) |
| [`brave-1.100-ios`](../profiles/brave-1.100-ios.json) | `safari-27-ios` | [github.com](https://github.com/brave/brave-browser/releases/tag/v1.100.60) | [baseline](../reference/baselines/brave-1.100-ios.json) |
| [`vivaldi-8.3-windows`](../profiles/vivaldi-8.3-windows.json) | `chrome-156-windows` | [vivaldi.com](https://vivaldi.com/blog/desktop/minor-update-six-8-3/) | [baseline](../reference/baselines/vivaldi-8.3-windows.json) |
| [`vivaldi-8.3-macos`](../profiles/vivaldi-8.3-macos.json) | `chrome-156-windows` | [vivaldi.com](https://vivaldi.com/blog/desktop/minor-update-six-8-3/) | [baseline](../reference/baselines/vivaldi-8.3-macos.json) |
| [`vivaldi-8.3-linux`](../profiles/vivaldi-8.3-linux.json) | `chrome-156-windows` | [vivaldi.com](https://vivaldi.com/blog/desktop/minor-update-six-8-3/) | [baseline](../reference/baselines/vivaldi-8.3-linux.json) |
| [`vivaldi-8.3-android`](../profiles/vivaldi-8.3-android.json) | `chrome-156-windows` | [vivaldi.com](https://vivaldi.com/blog/android/minor-update6-android-8-3/) | [baseline](../reference/baselines/vivaldi-8.3-android.json) |

### Firefox ESR and Linux

| Profile | Parent | Reference | Observation |
|---|---|---|---|
| [`firefox-153-esr-windows`](../profiles/firefox-153-esr-windows.json) | `firefox-155-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/153.9.0/releasenotes/) | [baseline](../reference/baselines/firefox-153-esr-windows.json) |
| [`firefox-153-esr-macos`](../profiles/firefox-153-esr-macos.json) | `firefox-155-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/153.9.0/releasenotes/) | [baseline](../reference/baselines/firefox-153-esr-macos.json) |
| [`firefox-153-esr-linux`](../profiles/firefox-153-esr-linux.json) | `firefox-155-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/153.9.0/releasenotes/) | [baseline](../reference/baselines/firefox-153-esr-linux.json) |
| [`firefox-158-linux`](../profiles/firefox-158-linux.json) | `firefox-158-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/158.0/releasenotes/) | [baseline](../reference/baselines/firefox-158-linux.json) |
| [`firefox-159-linux`](../profiles/firefox-159-linux.json) | `firefox-159-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/159.0/releasenotes/) | [baseline](../reference/baselines/firefox-159-linux.json) |
| [`firefox-160-linux`](../profiles/firefox-160-linux.json) | `firefox-160-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/160.0/releasenotes/) | [baseline](../reference/baselines/firefox-160-linux.json) |
| [`firefox-161-linux`](../profiles/firefox-161-linux.json) | `firefox-161-windows` | [www.firefox.com](https://www.firefox.com/en-US/firefox/161.0/releasenotes/) | [baseline](../reference/baselines/firefox-161-linux.json) |

## Verification

Run the following commands at the repository root. The first three are
offline. The last sends the selected profile to the public TLS diagnostic
endpoint and checks the existing baseline without updating it.

```sh
curlpro validate -coverage-only
go test ./internal/fingerprint -run TestFingerprintMatchesTheCaptures
python -m pytest python/tests/test_library_captures.py
curlpro validate -only chrome-159-linux -pause 2s
```
