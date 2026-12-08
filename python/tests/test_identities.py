"""The identity pools: what varies between real users of one browser
version besides the phone model, and how a session draws from them."""
import json
import re
from pathlib import Path

import curlpro
import pytest
from echo_stand import EchoStand

REPO = Path(__file__).resolve().parents[2]
SEED = json.loads((REPO / "scripts" / "identities.json").read_text("utf-8"))


def _profile(name: str) -> dict:
    return json.loads((REPO / "profiles" / f"{name}.json").read_text("utf-8"))


def test_the_pools_match_the_seed():
    # The generator's own check: a profile that drifted from the seed fails here.
    import subprocess, sys
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "gen-identities.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_windows_pool_covers_releases_and_builds():
    devs = _profile("chrome-153-windows")["devices"]
    assert len(devs) == len(SEED["windows"]) * len(SEED["chrome_builds"]["153"])
    assert {d["platform_version"] for d in devs} == {w["platform_version"] for w in SEED["windows"]}
    assert {d["full_version"] for d in devs} == set(SEED["chrome_builds"]["153"])
    assert all(d["hint_arch"] == "x86" and d["bitness"] == "64" and d["form_factors"] == "Desktop" for d in devs)
    assert {d["wow64"] for d in devs} == {"?0", "?1"}
    # The capture machine's own hints are the defaults, measured (STAGE19).
    values = _profile("chrome-153-windows")["client_hints"]["values"]
    assert values["sec-ch-ua-platform-version"] == '"10.0.0"' and values["sec-ch-ua-full-version"] == '"153.0.8010.52"'
    assert values["sec-ch-ua-full-version-list"] == \
        '"Google Chrome";v="153.0.8010.52", "Not_A Brand";v="8.0.0.0", "Chromium";v="153.0.8010.52"'


def test_a_desktop_device_reaches_the_hints_after_accept_ch():
    # A site asks with Accept-CH; the second request carries the identity's
    # build, Windows release and wow64, with the full-version list rebuilt
    # from the brand list — the rule measured on Chrome 153 and Chrome 152.
    with EchoStand() as st:
        st.routes["/x"] = (200, [("Accept-CH", "sec-ch-ua-full-version-list, sec-ch-ua-platform-version, sec-ch-ua-wow64, sec-ch-ua-arch, sec-ch-ua-bitness, sec-ch-ua-model, sec-ch-ua-form-factors, sec-ch-ua-full-version")], b"{}")
        with curlpro.Session("chrome-153-windows", device="Windows 11 24H2, Chrome 153.0.8010.53") as s:
            s.get(st.url + "/x")
            s.get(st.url + "/x")
            sent = st.last()
            assert sent["sec-ch-ua-platform-version"] == '"19.0.0"'
            assert sent["sec-ch-ua-full-version"] == '"153.0.8010.53"'
            assert sent["sec-ch-ua-full-version-list"] == \
                '"Google Chrome";v="153.0.8010.53", "Not_A Brand";v="8.0.0.0", "Chromium";v="153.0.8010.53"'
            assert sent["sec-ch-ua-wow64"] == "?0" and sent["sec-ch-ua-arch"] == '"x86"'
            assert sent["sec-ch-ua-bitness"] == '"64"' and sent["sec-ch-ua-model"] == '""'
            assert sent["sec-ch-ua-form-factors"] == '"Desktop"'
            assert s.fingerprint().device == "Windows 11 24H2, Chrome 153.0.8010.53"
            # The User-Agent does not move: Chromium's is frozen on the desktop.
            assert "Chrome/153.0.0.0" in sent["user-agent"]
        # Without a device the machine's defaults go out, and no finding fires:
        # a desktop that names no device is a real desktop.
        with curlpro.Session("chrome-153-windows") as s:
            s.get(st.url + "/x")
            s.get(st.url + "/x")
            assert st.last()["sec-ch-ua-wow64"] == "?1" and st.last()["sec-ch-ua-platform-version"] == '"10.0.0"'
            assert s.audit() == []


def test_random_draws_a_desktop_identity_and_the_tls_stays():
    seen, ja4 = set(), set()
    for _ in range(40):
        with curlpro.Session("chrome-153-macos", device="random") as s:
            fp = s.fingerprint()
            seen.add(fp.device)
            ja4.add(fp.ja4)
    assert len(seen) >= 15 and len(ja4) == 1


def test_ios_identity_rewrites_the_user_agent():
    with curlpro.Session("safari-26-ios", device="iPhone, iOS 26.4.1") as s:
        ua = s.fingerprint().user_agent
        # Safari 26 froze the OS token at 18_7; the real version is in Version/ only.
        assert "iPhone OS 18_7 like Mac OS X" in ua and "Version/26.4.1 " in ua
        assert s.fingerprint().device == "iPhone, iOS 26.4.1"
    uas = set()
    for _ in range(30):
        with curlpro.Session("safari-26-ios", device="random") as s:
            uas.add(s.fingerprint().user_agent)
    assert len(uas) >= 8
    with curlpro.Session("safari-26-ios") as s:
        assert "iPhone OS 26_0 like" in s.fingerprint().user_agent  # the captured string, untouched
        assert s.audit() == []  # Safari names no phone: nothing to ask for


def test_ios_pools_follow_each_safari_line():
    for name, spec in SEED["ios"].items():
        devs = _profile(name)["devices"]
        assert [d["version"] for d in devs] == spec["versions"]
        major = name.split("-")[1].split(".")[0]
        assert all(v.startswith(major + ".") for v in spec["versions"]), name
        # Safari 18 wrote the OS version into the string; Safari 26 pins it at
        # 18_7 (every 26.x seen in real traffic) and keeps the real one in Version/.
        frozen = spec.get("frozen_os")
        by_version = spec.get("frozen_os_by_version") or {}
        for d in devs:
            assert d["os_version"] == (by_version.get(d["version"]) or frozen
                                       or d["version"].replace(".", "_")), (name, d)
    assert SEED["ios"]["safari-26-ios"]["frozen_os"] == "18_7"
    assert "frozen_os" not in SEED["ios"]["safari-18.4-ios"]


def test_firefox_on_linux_may_carry_the_ubuntu_token():
    with curlpro.Session("firefox-150-linux", device="Linux, Ubuntu build") as s:
        assert "(X11; Ubuntu; Linux x86_64; rv:150.0)" in s.fingerprint().user_agent
    with curlpro.Session("firefox-150-linux", device="Linux, generic build") as s:
        assert "(X11; Linux x86_64; rv:150.0)" in s.fingerprint().user_agent


def test_a_delta_on_a_pooled_profile_has_no_pool_unless_it_says_so():
    """The macOS Safari profiles stand on the iOS captures, Edge on Chrome 153,
    the transcribed iOS and iPadOS deltas on the iOS captures: none of them may
    inherit a pool, a template or the parent's hint values."""
    pooled = {f"chrome-{v}-{o}" for v in (151, 152, 153, 154, 155, 156, 157, 158)
              for o in ("windows", "macos", "linux")} | set(SEED["ios"]) | {
        p.stem for p in (REPO / "profiles").glob("firefox-*-linux.json")}
    pooled |= {"chrome-159-windows", "chrome-159-macos"}  # Linux has no 159
    pooled |= {"crios-159-ios", "edgios-158-ios"}  # the iPhone apps on WebKit (fxios writes the frozen 18_7)
    pooled |= {"chrome-152-android", "chrome-156-android", "chrome-159-android", "yandex-26.8-android"}
    pooled |= {f"yandex-26.10-{o}" for o in ("windows", "macos", "linux", "ios")}
    # The files on disk, not the registry: another test may register a delta on
    # a pooled profile, and that one inherits the pool by design.
    for name in sorted(p.stem for p in (REPO / "profiles").glob("*.json")):
        caps = curlpro.capabilities(name)
        if name in pooled:
            assert caps["devices"], name
            continue
        assert caps["devices"] == [] and not caps["user_agent_varies"], name
        if name.startswith(("chrome-", "edge-", "opera-")) and caps.get("based_on") in pooled:
            assert not caps["client_hints"], name
    with pytest.raises(curlpro.ProfileCapabilityError):
        curlpro.Session("safari-18.0-macos", device="random")
    with curlpro.Session("edge-153-windows") as s:
        assert "sec-ch-ua-full-version-list" not in s.headers_for("GET", "https://a.test/")


def test_capabilities_list_the_identities():
    caps = curlpro.capabilities("chrome-153-windows")
    want = len(SEED["windows"]) * len(SEED["chrome_builds"]["153"])
    assert len(caps["devices"]) == want and "Windows 11 24H2, Chrome 153.0.8010.53" in caps["devices"]
    assert caps["client_hints"] is True
    assert curlpro.capabilities("safari-26-ios")["user_agent_varies"] is True
    assert curlpro.capabilities("chrome-153-windows")["user_agent_varies"] is False


def test_windows_platform_versions_are_the_documented_contract_versions():
    # 10.0.0 measured on the capture machine (Windows 10 22H2); 13–19 are the
    # Windows 11 contract versions Microsoft documents and Chromium knows.
    assert {w["platform_version"] for w in SEED["windows"]} <= {"10.0.0", "13.0.0", "14.0.0", "15.0.0", "19.0.0"}
    assert all(re.fullmatch(r"\d+\.0\.0", w["platform_version"]) for w in SEED["windows"])


def test_yandex_pools_vary_the_machine_and_keep_yandex_build():
    """Yandex writes its own build and brands into the hints: a desktop
    identity varies the system and the machine, never the build."""
    for name, platforms in (("yandex-26.10-windows", {"10.0.0", "14.0.0", "15.0.0", "19.0.0"}),
                            ("yandex-26.10-macos", None), ("yandex-26.10-linux", None)):
        devs = _profile(name)["devices"]
        assert devs and all("full_version" not in d for d in devs), name
        assert len({(d["dpr"], d["viewport"], d["device_memory"]) for d in devs}) > 1 or name.endswith("linux"), name
        if platforms:
            assert {d["platform_version"] for d in devs} == platforms
            assert {d["wow64"] for d in devs} == {"?0"}  # the 64-bit build on 64-bit Windows
        seen = set()
        for _ in range(12):
            with curlpro.Session(name, device="random") as s:
                fp = s.fingerprint()
                seen.add(fp.device)
                assert "YaBrowser/26.10.0.0" in fp.user_agent, name
        assert len(seen) > 1, name
    caps = curlpro.capabilities("yandex-26.10-macos")
    assert caps["source"]["kind"] == "derived" and caps["based_on"] == "yandex-26.10-windows"
    values = _profile("yandex-26.10-macos")["client_hints"]["values"]
    assert values["sec-ch-ua-full-version"] == '"26.10.3.771"' and values["sec-ch-ua-arch"] == '"arm"'
    assert '"YaBrowser";v="26.10.3.771"' in values["sec-ch-ua-full-version-list"]


def test_yandex_on_iphone_writes_the_real_ios_and_its_build():
    """Yandex's iPhone string, as seen in traffic: the real iOS version in
    three parts (where Safari freezes 18_7), Version/ the major, the build."""
    with curlpro.Session("yandex-26.10-ios", device="iPhone, iOS 26.6, Yandex 26.10.1.984") as s:
        ua = s.fingerprint().user_agent
        assert ua == ("Mozilla/5.0 (iPhone; CPU iPhone OS 26_6_0 like Mac OS X) AppleWebKit/605.1.15 "
                      "(KHTML, like Gecko) Version/26.0 YaBrowser/26.10.1.984.10 SA/3 Mobile/15E148 "
                      "Safari/604.1")
    uas = set()
    for _ in range(30):
        with curlpro.Session("yandex-26.10-ios", device="random") as s:
            ua = s.fingerprint().user_agent
            assert re.search(r"iPhone OS 26_\d+_\d+ like Mac OS X\).*Version/26\.0 YaBrowser/26\.10\.\d+\.\d+\.10 SA/3 ", ua), ua
            uas.add(ua)
    assert len(uas) >= 8
    # The hello is Safari 26's on iOS: Yandex on iPhone is WebKit.
    with curlpro.Session("yandex-26.10-ios") as y, curlpro.Session("safari-26-ios") as s:
        assert y.fingerprint().ja4 == s.fingerprint().ja4


def test_the_iphone_apps_write_their_own_strings():
    """Chrome, Firefox and Edge on the iPhone (strings seen in traffic,
    2026-12-08): WebKit's hello, each app's own User-Agent. Chrome and Edge
    write the real iOS version in three parts, Firefox the frozen 18_7."""
    with curlpro.Session("crios-159-ios", device="iPhone, iOS 27.0, Chrome 159.0.8154.57") as s:
        assert s.fingerprint().user_agent == (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 27_0_0 like Mac OS X) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) CriOS/159.0.8154.57 Mobile/15E148 Safari/604.1")
    with curlpro.Session("edgios-158-ios", device="iPhone, iOS 27.0.1, Edge 158.0.4370.45") as s:
        assert s.fingerprint().user_agent == (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 27_0_1 like Mac OS X) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) EdgiOS/158.0.4370.45 Version/27.0 Mobile/15E148 Safari/604.1")
    with curlpro.Session("fxios-162-ios") as f, curlpro.Session("safari-27-ios") as s:
        assert "CPU iPhone OS 18_7 like Mac OS X" in f.fingerprint().user_agent
        assert f.fingerprint().ja4 == s.fingerprint().ja4
    for n in ("crios-159-ios", "fxios-162-ios", "edgios-158-ios", "yandex-26.10-ios"):
        assert curlpro.capabilities(n)["family"] == "safari", n
    with curlpro.Session("safari-27-ios", device="iPhone, iOS 27.2") as s:
        assert "18_7 like Mac OS X" in s.fingerprint().user_agent and "Version/27.2 " in s.fingerprint().user_agent


def test_safari_27_is_what_its_signatures_show():
    """curl-impersonate's safari270 and safari270_ios signatures (2026-12-07):
    iOS 27 sends macOS Safari's hello — AES-256 first among the TLS 1.3
    suites, X25519MLKEM768 first, no session_ticket, no padding — and an
    Upgrade-Insecure-Requests after Accept-Encoding; macOS 27 added zstd."""
    with curlpro.Session("safari-27-ios") as s, curlpro.Session("safari-26-ios") as old:
        fp, fold = s.fingerprint(), old.fingerprint()
    assert fp.ciphers[:3] == ["1302", "1303", "1301"]
    assert [c for c in fp.curves if int(c, 16) & 0x0F0F != 0x0A0A][0] == "11ec"
    assert "0023" not in fp.extensions and "0015" not in fp.extensions
    assert fp.ja4 != fold.ja4, "iOS 26.0 sent a hello of its own"
    names = [h for h in fp.headers if not h.startswith(":")]
    assert names[-1] == "upgrade-insecure-requests" and names[-2] == "accept-encoding"
    for n in ("safari-27-macos", "safari-27.2-macos"):
        with curlpro.Session(n) as s, curlpro.Session("safari-26.0.1-macos") as base:
            vals = {h["name"]: h["value"] for h in s.fingerprint().to_dict()["header_values"]}
            assert vals["accept-encoding"] == "gzip, deflate, br, zstd", n
            assert s.fingerprint().ja4 == base.fingerprint().ja4, n


def _quic_hello(name: str) -> tuple[list[int], list[int], list[int]]:
    """A profile's QUIC ClientHello: its suites, its extensions and the IDs
    of its transport parameters, in wire order."""
    import base64

    raw = base64.b64decode(_profile(name)["quic"]["raw_client_hello"])
    body, at = raw[4:], 34
    assert body[at] == 0, "QUIC has no middlebox compatibility mode: an empty session ID"
    at += 1
    n = int.from_bytes(body[at:at + 2], "big")
    suites = [int.from_bytes(body[at + 2 + i:at + 4 + i], "big") for i in range(0, n, 2)]
    at += 2 + n
    at += 1 + body[at]
    end, at = at + 2 + int.from_bytes(body[at:at + 2], "big"), at + 2
    exts, tps = [], []
    while at < end:
        t, ln = int.from_bytes(body[at:at + 2], "big"), int.from_bytes(body[at + 2:at + 4], "big")
        data, at = body[at + 4:at + 4 + ln], at + 4 + ln
        exts.append(t)
        while t == 57 and data:
            vals = []
            for _ in range(2):
                size = 1 << (data[0] >> 6)
                vals.append(int.from_bytes(bytes([data[0] & 0x3F]) + data[1:size], "big"))
                data = data[size:]
            tps.append(vals[0])
            data = data[vals[1]:]
    return suites, exts, tps


def test_safari_27_speaks_http3_as_its_signatures_show():
    """Safari 27's HTTP/3 (0.40.1): the transport parameters in the order
    curl-impersonate's safari270 and safari270_ios signatures give, and a
    QUIC hello that is the TCP one under BoringSSL's TLS 1.3-only rules."""
    grease = 0x0A0A
    for n, want in (("safari-27-macos", [9, 14, 15, 1, 4, 5, 6, 7]),
                    ("safari-27.2-macos", [9, 14, 15, 1, 4, 5, 6, 7]),
                    ("safari-27-ios", [9, 14, 15, 4, 5, 6, 7, 0xFF080808])):
        suites, exts, tps = _quic_hello(n)
        assert tps == want, n
        assert suites == [grease, 0x1302, 0x1303, 0x1301], n
        # The TCP hello's order, less what BoringSSL offers only below TLS 1.3,
        # with quic_transport_parameters after supported_versions.
        assert exts == [grease, 0, 10, 16, 5, 13, 18, 51, 45, 43, 57, 27, grease], n
        assert "h3" in curlpro.capabilities(n)["protocols"], n
    for n in ("crios-159-ios", "fxios-162-ios", "edgios-158-ios"):
        assert "h3" in curlpro.capabilities(n)["protocols"], n
