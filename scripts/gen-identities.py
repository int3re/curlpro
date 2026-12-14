"""Write the identity pools — what varies between real users of one browser
version besides the phone model — into the profiles.

The Android pool (``gen-devices.py``) answered one question: which phone. This
one answers the rest, per family, from the committed seed
``scripts/identities.json``, which names its sources:

- Chromium on Windows: the Windows release (``sec-ch-ua-platform-version``:
  the UniversalApiContract version, 10.0.0 for Windows 10 22H2 as measured on
  the capture machine, 14/15/19 for Windows 11), the exact Chrome build
  (``sec-ch-ua-full-version`` and the versions inside ``-full-version-list``,
  from chromiumdash) and whether the browser is a 32-bit process on 64-bit
  Windows (``sec-ch-ua-wow64``). Arch ``x86``, bitness ``64``, form factor
  ``Desktop`` — Chromium reports those for every Windows desktop.
- Chromium on macOS: the macOS version and the CPU (``arm`` on Apple
  silicon, ``x86`` on Intel), and the build.
- Chromium on Linux: only the build — Chromium sends an empty platform
  version there (``user_agent_utils.cc``), and the architecture is x86-64.
- Safari on iOS: the iOS version. Safari 18 writes it into the User-Agent
  twice — ``iPhone OS 18_1_1`` and ``Version/18.1.1``; Safari 26 froze the OS
  token at ``18_7`` and writes the real version only in ``Version/26.0.1``
  (every 26.x seen in real traffic says so) — so the pool needs a template.
  Each captured iOS profile takes the versions of its own Safari line.
- Firefox on Linux: the distribution token some builds carry (``Ubuntu; ``).

Desktop Chromium profiles also receive the ``client_hints`` section they
lacked: the header order after ``Accept-CH``/``Critical-CH`` as measured on
Chrome 153 / Windows 10 (STAGE19) — the navigation order from the stand's
second page, the fetch order from the Pixel 7 capture of Chrome 152, which the
desktop capture matched wherever no custom header disturbed the cluster — and
the default values of the capture machine, so that a session without a device
chosen still answers a site the way that machine does. Elsewhere the defaults
are the first release of the pool on the newest build of the version: Chrome
updates itself, so the build a version's users run is mostly its last one, and
the first build named a browser nobody had kept.

Every desktop identity also names its machine (``machines`` in the seed):
the RAM, the scale factor, the viewport — a maximized window on Windows,
derived on macOS and Linux — the colour scheme and the connection, whose
Chromium default estimate gives rtt and downlink: the device-memory, dpr,
viewport, network and sec-ch-prefers-* hints a site may ask for (STAGE45).
Mac machines are listed per CPU. The machines are cycled over the pool, so
each identity is one consistent computer; the defaults are the first machine
of the system's list, on Windows the capture machine.

Without ``device=`` a session sends the defaults, a real machine; with
``device="random"`` it draws one identity from the pool for its lifetime, as
``chrome-152-android`` draws a phone. The TLS never changes: that is the point.

Run: ``python scripts/gen-identities.py`` (``--check`` in CI fails on drift).
"""
from __future__ import annotations

import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEED = ROOT / "scripts" / "identities.json"
PROFILES = ROOT / "profiles"

# Measured on Chrome 153 / Windows 10 22H2, 2026-09-22 (STAGE19): the hints
# the capture machine sends once a site asked, and the order it sends them in.
MACHINE = {
    "sec-ch-ua-full-version": '"153.0.8010.52"',
    "sec-ch-ua-arch": '"x86"',
    "sec-ch-ua-platform-version": '"10.0.0"',
    "sec-ch-ua-model": '""',
    "sec-ch-ua-bitness": '"64"',
    "sec-ch-ua-wow64": "?1",
    "sec-ch-ua-form-factors": '"Desktop"',
}
# The cache's slots are where capture/cache saw Chrome 154 put them (and
# gen-resources.py puts them into the ordinary orders): a reload's
# cache-control first, the validators between cookie and priority.
NAV_ORDER = [
    "cache-control",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-full-version", "sec-ch-ua-arch",
    "sec-ch-ua-platform", "sec-ch-ua-platform-version", "sec-ch-ua-model",
    "sec-ch-ua-bitness", "sec-ch-ua-wow64", "sec-ch-ua-full-version-list",
    "sec-ch-ua-form-factors", "upgrade-insecure-requests", "user-agent", "accept",
    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
    "referer", "accept-encoding", "accept-language", "cookie",
    "if-none-match", "if-modified-since", "priority",
]
FETCH_ORDER = [
    "content-length", "sec-ch-ua-full-version-list", "sec-ch-ua-platform", "sec-ch-ua",
    "sec-ch-ua-bitness", "sec-ch-ua-model", "sec-ch-ua-mobile", "sec-ch-ua-form-factors",
    "sec-ch-ua-wow64", "sec-ch-ua-arch", "sec-ch-ua-full-version", "user-agent",
    "content-type", "sec-ch-ua-platform-version", "accept", "origin", "sec-fetch-site",
    "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language",
    "cookie", "if-none-match", "if-modified-since", "priority",
]

# Which desktop Chromium profiles carry a pool: (profile, os, chrome major).
DESKTOP = [
    ("chrome-151-windows", "windows", "151"), ("chrome-151-macos", "macos", "151"), ("chrome-151-linux", "linux", "151"),
    ("chrome-152-windows", "windows", "152"), ("chrome-152-macos", "macos", "152"), ("chrome-152-linux", "linux", "152"),
    ("chrome-153-windows", "windows", "153"), ("chrome-153-macos", "macos", "153"), ("chrome-153-linux", "linux", "153"),
    # Derived, not captured (scripts/derive-current.py): the pool is Chrome 154's
    # builds on the 153 capture's hints order.
    ("chrome-154-windows", "windows", "154"), ("chrome-154-macos", "macos", "154"), ("chrome-154-linux", "linux", "154"),
    # Chrome 155 to 158 for Windows are captured (2026-10-10, 2026-10-29,
    # 2026-11-06, 2026-11-29); their macOS and Linux twins, and Chrome 159,
    # are derived (scripts/derive-current.py).
    ("chrome-155-windows", "windows", "155"), ("chrome-155-macos", "macos", "155"), ("chrome-155-linux", "linux", "155"),
    ("chrome-156-windows", "windows", "156"), ("chrome-156-macos", "macos", "156"), ("chrome-156-linux", "linux", "156"),
    ("chrome-157-windows", "windows", "157"), ("chrome-157-macos", "macos", "157"), ("chrome-157-linux", "linux", "157"),
    ("chrome-158-windows", "windows", "158"), ("chrome-158-macos", "macos", "158"), ("chrome-158-linux", "linux", "158"),
    ("chrome-159-windows", "windows", "159"), ("chrome-159-macos", "macos", "159"),
    ("chrome-159-linux", "linux", "159-linux"),
    ("chrome-160-windows", "windows", "160"), ("chrome-160-macos", "macos", "160"),
]
# Not edge-153-windows: Edge writes its own build into "Microsoft Edge";v= and
# sec-ch-ua-full-version (153.0.3xxx.xx) next to Chromium's in the list, and
# neither the Edge builds nor which Chromium build each carries is known here
# without a real Edge on the stand. It keeps the pre-0.11 behaviour: no pool,
# no high-entropy hints.

# Deltas on a pooled desktop that carry hint values of their own, measured:
# Brave answers six hints, its builds zeroed, which no pool of Chrome builds
# could -- eight from 1.100, the viewport's two added (2026-11-29). They keep
# their values and their order; only the pool is emptied.
OWN_HINTS = {"brave-1.98-windows", "brave-1.100-windows"}

# Yandex Browser 26.10 (STAGE46): the Windows capture, its macOS and Linux
# twins (derive-current.py) and the iPhone on WebKit. Yandex writes its own
# build and brands into the hints, so a desktop pool varies the system and
# the machine and not the build: no full_version on its identities, and the
# measured values stand. Windows: the 64-bit build, which Yandex's installer
# puts on 64-bit Windows (wow64 ?0, measured), on every release and machine.
YANDEX_DESKTOP = [("yandex-26.10-windows", "windows"), ("yandex-26.10-macos", "macos"),
                  ("yandex-26.10-linux", "linux")]
# The iPhone builds of 26.10 seen in traffic (useragents.io, 2026-11-03), and
# the string they write: the real iOS version in three parts, Version/ the
# major with .0.
YANDEX_IOS = "yandex-26.10-ios"
YANDEX_IOS_BUILDS = ["26.10.0.1738", "26.10.1.984", "26.10.3.674", "26.10.4.504"]
YANDEX_IOS_TEMPLATE = ("Mozilla/5.0 (iPhone; CPU iPhone OS {os_version} like Mac OS X) AppleWebKit/605.1.15 "
                       "(KHTML, like Gecko) Version/{version} YaBrowser/{full_version}.10 SA/3 Mobile/15E148 "
                       "Safari/604.1")
# Chrome and Edge on the iPhone (derive-current.py, 2026-12-08): WebKit, and
# a string with the real iOS version in three parts and the app's full build —
# Edge adding Version/ with the iOS major and .0. They stand on safari-27-ios,
# whose hello is iOS 27's, so their pools draw the iOS 27 releases
# (support.apple.com/en-us/100100; 27.1 came for one new iPhone only) under
# each build seen in traffic (useragents.io). Firefox on the iPhone writes the
# frozen 18_7 and no build of the system: nothing varies, no pool.
IOS_APPS = {
    "crios-159-ios": {
        "label": "Chrome", "builds": ["159.0.8154.57"],
        "template": ("Mozilla/5.0 (iPhone; CPU iPhone OS {os_version} like Mac OS X) AppleWebKit/605.1.15 "
                     "(KHTML, like Gecko) CriOS/{full_version} Mobile/15E148 Safari/604.1")},
    "edgios-158-ios": {
        "label": "Edge", "builds": ["158.0.4370.45", "158.0.4370.61"],
        "template": ("Mozilla/5.0 (iPhone; CPU iPhone OS {os_version} like Mac OS X) AppleWebKit/605.1.15 "
                     "(KHTML, like Gecko) EdgiOS/{full_version} Version/{version} Mobile/15E148 Safari/604.1")},
}
IOS_APP_VERSIONS = ["27.0", "27.0.1", "27.2", "27.2.1"]

IOS_TEMPLATE = ("Mozilla/5.0 (iPhone; CPU iPhone OS {os_version} like Mac OS X) AppleWebKit/605.1.15 "
                "(KHTML, like Gecko) Version/{version} Mobile/15E148 Safari/604.1")


def seed() -> dict:
    return json.loads(SEED.read_text(encoding="utf-8"))


def full_version_list(brands: str, full: str) -> str:
    major = full.split(".")[0]
    parts = []
    for part in brands.split(", "):
        name, _, v = part.partition(";v=")
        v = v.strip('"')
        parts.append(f'{name};v="{full}"' if v == major else f'{name};v="{v}.0.0.0"')
    return ", ".join(parts)


def machine(os_: str, i: int, s: dict, windows_name: str = "", arch: str = "arm") -> dict:
    """The i-th machine of the system's list as device fields. The viewport:
    on Windows a maximized window — the screen in CSS pixels less the taskbar
    (Windows 11 has a taller one) and Chrome's own UI; on a Mac the screen in
    points less the menu bar, Chrome's UI and the Dock; on Linux less the top
    bar and Chrome's UI. The network is Chromium's default for the
    connection."""
    m = s["machines"]
    machines = m[os_][arch] if os_ == "macos" else m[os_]
    spec = machines[i % len(machines)]
    w, h = (int(x) for x in spec["screen"].split("x"))
    if os_ == "windows":
        dpr = float(spec["dpr"])
        bar = m["taskbar"]["windows11" if "Windows 11" in windows_name else "windows10"]
        w, h = round(w / dpr), round(h / dpr) - bar - m["chrome_ui"]
    elif os_ == "macos":
        h -= m["menu_bar"]["notch" if spec.get("notch") else "plain"] + m["chrome_ui_mac"] + m["dock"]
    else:
        h -= m["top_bar_linux"] + m["chrome_ui"]
    net = m["networks"][spec["connection"]]
    return {"device_memory": spec["device_memory"], "dpr": spec["dpr"], "viewport": f"{w}x{h}",
            "color_scheme": spec["color_scheme"], "rtt": net["rtt"], "downlink": net["downlink"],
            "ect": net["ect"]}


def desktop_devices(os_: str, major: str, s: dict) -> list[dict]:
    builds = s["chrome_builds"][major]
    out = []
    if os_ == "windows":
        for ri, w in enumerate(s["windows"]):
            for b in builds:
                out.append({"name": f"{w['name']}, Chrome {b}", "platform_version": w["platform_version"],
                            "full_version": b, "hint_arch": "x86", "bitness": "64", "wow64": w["wow64"],
                            "form_factors": "Desktop", **machine(os_, len(out) + ri, s, w["name"])})
    elif os_ == "macos":
        for ri, m in enumerate(s["macos"]):
            for b in builds:
                out.append({"name": f"{m['name']} ({'Apple silicon' if m['arch'] == 'arm' else 'Intel'}), Chrome {b}",
                            "platform_version": m["platform_version"], "full_version": b, "hint_arch": m["arch"],
                            "bitness": "64", "wow64": "?0", "form_factors": "Desktop",
                            **machine(os_, len(out) + ri, s, arch=m["arch"])})
    else:
        for b in builds:
            out.append({"name": f"Linux, Chrome {b}", "full_version": b, "hint_arch": "x86", "bitness": "64",
                        "wow64": "?0", "form_factors": "Desktop", **machine(os_, len(out), s)})
    return out


def machine_values(os_: str, s: dict) -> dict:
    """The new hints' defaults: the first machine of the system (on a Mac the
    first Apple-silicon one), no preference for motion or transparency."""
    m = machine(os_, 0, s, "Windows 10")
    v = {"device-memory": m["device_memory"], "sec-ch-device-memory": m["device_memory"],
         "dpr": m["dpr"], "sec-ch-dpr": m["dpr"]}
    w, h = m["viewport"].split("x")
    v.update({"viewport-width": w, "sec-ch-viewport-width": w, "sec-ch-viewport-height": h})
    v.update({"rtt": m["rtt"], "downlink": m["downlink"], "ect": m["ect"],
              "sec-ch-prefers-color-scheme": m["color_scheme"],
              "sec-ch-prefers-reduced-motion": "no-preference",
              "sec-ch-prefers-reduced-transparency": "no-preference"})
    return v


def desktop_values(os_: str, major: str, brands: str, s: dict) -> dict:
    """The hints a session sends without a device: the capture machine's on
    chrome-153-windows, elsewhere the pool's first release on the version's
    newest build (until 2026-10-10 its first build, 155.0.8059.12 on the
    default profile while Chrome 155 was at .39)."""
    if os_ == "windows" and major == "153":
        v = dict(MACHINE)
    else:
        newest = s["chrome_builds"][major][-1]
        d = next(d for d in desktop_devices(os_, major, s) if d["full_version"] == newest)
        v = {"sec-ch-ua-full-version": f'"{d["full_version"]}"', "sec-ch-ua-arch": f'"{d["hint_arch"]}"',
             "sec-ch-ua-platform-version": f'"{d.get("platform_version", "")}"', "sec-ch-ua-model": '""',
             "sec-ch-ua-bitness": '"64"', "sec-ch-ua-wow64": d["wow64"], "sec-ch-ua-form-factors": '"Desktop"'}
    v["sec-ch-ua-full-version-list"] = full_version_list(brands, v["sec-ch-ua-full-version"].strip('"'))
    v.update(machine_values(os_, s))
    return v


def resolved_header(name: str, key: str) -> str:
    """A navigation header's value as the chain resolves it."""
    seen = set()
    while name and name not in seen:
        seen.add(name)
        d = json.loads((PROFILES / f"{name}.json").read_text(encoding="utf-8"))
        for h in (d.get("headers") or {}).get("order", []):
            if h["key"].lower() == key and h["value"]:
                return h["value"]
        name = d.get("based_on")
    return ""


def machine_name(os_: str, i: int, s: dict, arch: str = "arm") -> str:
    m = s["machines"]
    spec = (m[os_][arch] if os_ == "macos" else m[os_])[i]
    return f"{spec['screen']} at {spec['dpr']}x, {spec['device_memory']} GB"


def yandex_desktop_devices(os_: str, s: dict) -> list[dict]:
    """Every release of the system on every machine of its list."""
    out = []
    machines = s["machines"]
    if os_ == "windows":
        for w in (w for w in s["windows"] if w["wow64"] == "?0"):
            for i in range(len(machines["windows"])):
                out.append({"name": f"{w['name']}, {machine_name(os_, i, s)}",
                            "platform_version": w["platform_version"], "hint_arch": "x86", "bitness": "64",
                            "wow64": "?0", "form_factors": "Desktop", **machine(os_, i, s, w["name"])})
    elif os_ == "macos":
        for m in s["macos"]:
            for i in range(len(machines["macos"][m["arch"]])):
                out.append({"name": f"{m['name']} ({'Apple silicon' if m['arch'] == 'arm' else 'Intel'}), "
                                    f"{machine_name(os_, i, s, m['arch'])}",
                            "platform_version": m["platform_version"], "hint_arch": m["arch"], "bitness": "64",
                            "wow64": "?0", "form_factors": "Desktop", **machine(os_, i, s, arch=m["arch"])})
    else:
        for i in range(len(machines["linux"])):
            out.append({"name": f"Linux, {machine_name(os_, i, s)}", "hint_arch": "x86", "bitness": "64",
                        "wow64": "?0", "form_factors": "Desktop", **machine(os_, i, s)})
    return out


def yandex_values(os_: str, s: dict) -> dict:
    """A twin's defaults: the Windows capture's values — Yandex's build and
    brands — with the platform, the architecture and the machine of the
    system's first identity."""
    v = dict(json.loads((PROFILES / "yandex-26.10-windows.json").read_text(encoding="utf-8"))
             ["client_hints"]["values"])
    d = yandex_desktop_devices(os_, s)[0]
    v.update({"sec-ch-ua-arch": f'"{d["hint_arch"]}"', "sec-ch-ua-platform-version": f'"{d.get("platform_version", "")}"',
              "sec-ch-ua-bitness": '"64"', "sec-ch-ua-wow64": "?0"})
    v.update(machine_values(os_, s))
    return v


def yandex_ios_devices(s: dict) -> list[dict]:
    """The iOS 26 versions of the Safari line under each 26.10 build."""
    out = []
    for v in s["ios"]["safari-26-ios"]["versions"]:
        parts = v.split(".") + ["0"] * (3 - len(v.split(".")))
        for b in YANDEX_IOS_BUILDS:
            out.append({"name": f"iPhone, iOS {v}, Yandex {b}", "os_version": "_".join(parts),
                        "version": f"{parts[0]}.0", "full_version": b})
    return out


def ios_app_devices(app: dict, s: dict) -> list[dict]:
    """An iPhone app on WebKit: every iOS 27 release under each of its
    builds, the version written in full (27_2_1, 27_0_0)."""
    out = []
    for v in IOS_APP_VERSIONS:
        parts = v.split(".") + ["0"] * (3 - len(v.split(".")))
        for b in app["builds"]:
            out.append({"name": f"iPhone, iOS {v}, {app['label']} {b}", "os_version": "_".join(parts),
                        "version": f"{parts[0]}.0", "full_version": b})
    return out


def ios_devices(spec: dict) -> list[dict]:
    """One identity per iOS version of the line; ``frozen_os`` is the OS token
    Safari 26 pins the string to while ``Version/`` keeps the real one."""
    frozen = spec.get("frozen_os")
    by_version = spec.get("frozen_os_by_version") or {}
    return [{"name": f"iPhone, iOS {v}", "os_version": by_version.get(v) or frozen or v.replace(".", "_"),
             "version": v}
            for v in spec["versions"]]


def wanted() -> dict[str, dict]:
    """profile name -> the fields the generator owns and their wanted content."""
    s = seed()
    out: dict[str, dict] = {}
    for name, os_, major in DESKTOP:
        brands = resolved_header(name, "sec-ch-ua")
        out[name] = {
            "client_hints": {
                "values": desktop_values(os_, major, brands, s),
                "order": [{"key": k, "value": ""} for k in NAV_ORDER],
                "fetch_order": [{"key": k, "value": ""} for k in FETCH_ORDER],
            },
            "devices": desktop_devices(os_, major, s),
            "device_kind": "desktop",
        }
    for name, spec in s["ios"].items():
        out[name] = {"devices": ios_devices(spec), "device_kind": "iphone",
                     "user_agent_template": IOS_TEMPLATE}
    for name, os_ in YANDEX_DESKTOP:
        out[name] = {"devices": yandex_desktop_devices(os_, s), "device_kind": "desktop"}
        if os_ != "windows":
            out[name]["client_hints"] = {"values": yandex_values(os_, s)}
    out[YANDEX_IOS] = {"devices": yandex_ios_devices(s), "device_kind": "iphone",
                       "user_agent_template": YANDEX_IOS_TEMPLATE}
    for name, app in IOS_APPS.items():
        out[name] = {"devices": ios_app_devices(app, s), "device_kind": "iphone",
                     "user_agent_template": app["template"]}
    for p in sorted(PROFILES.glob("firefox-*-linux.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        ua = d["headers"]["user_agent"]
        # The profile's own string may already carry the Ubuntu token (wreq-util's
        # Firefox strings do); the template takes either shape.
        tpl = re.sub(r"\(X11; (?:Ubuntu; )?Linux x86_64;", "(X11; {distro}Linux x86_64;", ua)
        out[p.stem] = {"devices": list(s["firefox_linux"]), "device_kind": "distro",
                       "user_agent_template": tpl}
    # A delta inherits its parent's pool, and most deltas on a pooled profile
    # must not have one: the macOS Safari profiles stand on the iOS captures,
    # edge-153-windows on chrome-153-windows (Edge writes its own build into the
    # list, unknown here), the transcribed iOS and iPadOS deltas on the iOS
    # captures. Each gets an explicit empty pool — and, under a desktop parent,
    # an empty hints section, because the inherited values would carry the
    # parent's brands and build.
    desktop = {name for name, _, _ in DESKTOP}
    for p in sorted(PROFILES.glob("*.json")):
        if p.stem in out or json.loads(p.read_text(encoding="utf-8")).get("devices"):
            continue  # pooled here, or by gen-devices.py (the Android phones)
        pooled = [a for a in chain(p.stem) if a in out]
        if not pooled:
            continue
        want = {"devices": []}
        if any(a in desktop for a in pooled) and p.stem not in OWN_HINTS:
            want["client_hints"] = {"values": {}, "order": [], "fetch_order": []}
        out[p.stem] = want
    return out


def chain(name: str) -> list[str]:
    """The ancestors of a profile, nearest first."""
    out, seen = [], {name}
    while True:
        d = json.loads((PROFILES / f"{name}.json").read_text(encoding="utf-8"))
        name = d.get("based_on")
        if not name or name in seen:
            return out
        seen.add(name)
        out.append(name)


def main() -> int:
    check = "--check" in sys.argv
    drift = False
    for name, want in wanted().items():
        path = PROFILES / f"{name}.json"
        if not path.exists():
            print(f"{name}: no such profile", file=sys.stderr)
            drift = True
            continue
        raw = path.read_bytes()
        nl = "\r\n" if b"\r\n" in raw else "\n"
        profile = json.loads(raw.decode("utf-8"))
        changed = False
        for key, value in want.items():
            if key == "user_agent_template":
                if profile.setdefault("headers", {}).get("user_agent_template") != value:
                    profile["headers"]["user_agent_template"] = value
                    changed = True
            elif profile.get(key) != value:
                profile[key] = value
                changed = True
        if not changed:
            continue
        if check:
            print(f"{name}: differs from the seed", file=sys.stderr)
            drift = True
            continue
        text = json.dumps(profile, ensure_ascii=False, indent=2) + "\n"
        io.open(path, "wb").write(text.replace("\n", nl).encode("utf-8"))
        n = len(want.get("devices", []))
        print(f"{name}: wrote {n} identities" if n else f"{name}: no pool of its own")
    return 1 if (check and drift) else 0


if __name__ == "__main__":
    sys.exit(main())
