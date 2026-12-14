"""Loads the repository profiles once for every test module, and keeps the
machine's proxy out of the tests.

Installed from a wheel the package carries its profiles and loads them on
first use; run from the repository there is no such directory, and each
test module used to carry this fixture of its own.
"""
import json
import os
import socket
import sys
from pathlib import Path

import curlpro
from curlpro.browser import find_chrome
import pytest

REPO = Path(__file__).resolve().parents[2]

PROXY_VARIABLES = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
                   "NO_PROXY", "no_proxy")


@pytest.fixture(autouse=True)
def _browser_runtime(request):
    if request.node.get_closest_marker("browser") is None:
        return
    if not find_chrome():
        pytest.skip("Chrome or Edge is required")
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        pytest.skip("Chrome needs a display, e.g. xvfb-run")


@pytest.fixture(scope="session", autouse=True)
def _repository_profiles():
    curlpro.load_profiles(REPO / "profiles")


@pytest.fixture(autouse=True)
def _no_machine_proxy(monkeypatch):
    """A session trusts the environment by default, and a machine's proxy
    (HTTPS_PROXY=http://127.0.0.1:10809 on the one these were written on)
    took the tests' requests: HTTP/3 refused through an http:// proxy, stands
    on 127.0.0.1 reached through it or not at all. A test that wants a proxy
    in the environment sets it itself. CURLPRO_TESTS_KEEP_PROXY=1 keeps the
    machine's — for network tests behind a proxy there is no way around.
    Python reads the environment for every request (Session._route), so this
    holds on every system, Linux included."""
    if os.environ.get("CURLPRO_TESTS_KEEP_PROXY") == "1":
        return
    for name in PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def httpbin():
    """Probe once, only when a selected test actually needs httpbin."""
    try:
        with socket.create_connection(("httpbin.org", 443), timeout=5):
            pass
    except OSError as exc:
        pytest.skip(f"no access to httpbin.org: {exc}")


@pytest.fixture(scope="session")
def http3_target():
    """Only the Go integration runner supplies a loopback port and temporary CA."""
    config = json.loads(os.environ.get("CURLPRO_TEST_HTTP3", "null"))

    def target(url, *, ech=False):
        if config is None:
            return url, {"trust_env": False}
        host = "h3ech.test" if ech else "localhost"
        path = "/ech" if ech else "/fp" if url.endswith("/fp") else "/"
        options = {"verify": config["ca"], "trust_env": False, "dns": config["dns"] if ech else "off"}
        return f"https://{host}:{int(config['port'])}{path}", options

    return target


@pytest.fixture(scope="session")
def require_quic():
    """Distinguish a silent UDP path from an HTTP/3 regression.

    Only skip a timeout if a second HTTP/3 implementation also times out.
    curl_cffi is optional. Without it, let the original error surface.
    """
    def probe(url):
        try:
            with curlpro.Session(http3=True, trust_env=False, timeout=8) as session:
                assert session.get(url).proto.startswith("HTTP/3")
        except curlpro.Timeout as timeout:
            try:
                from curl_cffi import requests
            except ImportError:
                raise timeout from None
            try:
                with requests.Session(trust_env=False) as control:
                    control.get(url, http_version="v3only", timeout=8, allow_redirects=False)
            except requests.exceptions.Timeout:
                pytest.skip(f"QUIC timeout with both curlPro and curl_cffi at {url}")
            raise

    return probe
