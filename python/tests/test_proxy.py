"""Checking proxies against local servers.

Every proxy counts its tunnels, so the test confirms not only that the request
succeeded but that it really went through the proxy rather than past it.
"""

from __future__ import annotations

import socket

import pytest

import curlpro
from proxyserver import HTTPProxy, Socks5Proxy

TARGET = "https://httpbin.org/get"

pytestmark = pytest.mark.network


def test_http_connect_proxy(httpbin):
    with HTTPProxy() as proxy:
        with curlpro.Session(proxy=f"http://{proxy.url_host}") as s:
            r = s.get(TARGET)
        assert r.status == 200
        assert proxy.tunnels == ["httpbin.org:443"], "the request did not go through the proxy"


def test_http_proxy_with_auth(httpbin):
    with HTTPProxy(auth=("user", "s3cret")) as proxy:
        with curlpro.Session(proxy=f"http://user:s3cret@{proxy.url_host}") as s:
            assert s.get(TARGET).status == 200
        assert proxy.tunnels == ["httpbin.org:443"]
        # One refusal is mandatory: the first CONNECT goes without credentials,
        # as in a browser, and they are added only in response to a 407.
        assert proxy.rejected == 1


def test_http_proxy_rejects_wrong_password():
    with HTTPProxy(auth=("user", "s3cret")) as proxy:
        with curlpro.Session(proxy=f"http://user:wrong@{proxy.url_host}") as s:
            with pytest.raises(curlpro.CurlProError, match="407"):
                s.get(TARGET)
        # Two refusals: the probing CONNECT without credentials and a retry with wrong ones.
        assert proxy.rejected == 2
        assert proxy.tunnels == []


def test_socks5_proxy(httpbin):
    with Socks5Proxy() as proxy:
        with curlpro.Session(proxy=f"socks5://{proxy.url_host}") as s:
            assert s.get(TARGET).status == 200
        assert proxy.tunnels == ["httpbin.org:443"]


def test_socks5_proxy_with_auth(httpbin):
    with Socks5Proxy(auth=("user", "s3cret")) as proxy:
        with curlpro.Session(proxy=f"socks5://user:s3cret@{proxy.url_host}") as s:
            assert s.get(TARGET).status == 200
        assert proxy.tunnels == ["httpbin.org:443"]


def test_socks5_proxy_rejects_wrong_password():
    with Socks5Proxy(auth=("user", "s3cret")) as proxy:
        with curlpro.Session(proxy=f"socks5://user:wrong@{proxy.url_host}") as s:
            with pytest.raises(curlpro.CurlProError):
                s.get(TARGET)
        assert proxy.tunnels == []


def test_fingerprint_survives_proxy():
    """A proxy must not affect the TLS fingerprint: it tunnels bytes.

    Checked on a local stand rather than an external service: a test about
    tunnelling must not fail because of somebody else's network.
    """
    try:
        with socket.create_connection(("localhost", 8443), timeout=1):
            pass
    except OSError:
        pytest.skip("no echo-server on :8443")

    # The echo server includes random GREASE signature algorithms in its
    # JA4 hash. Use the same fixed profile as test_smoke's reference test,
    # so the complete server hash can be compared across fresh connections.
    def observed(proxy=None):
        with curlpro.Session("chrome-151-windows", proxy=proxy, verify=False) as session:
            actual = session.get("https://localhost:8443/json").json()["ja4"]
            assert actual == session.fingerprint().ja4
            return actual

    direct = observed()
    with Socks5Proxy() as proxy:
        through_socks = observed(f"socks5://{proxy.url_host}")
        assert proxy.tunnels == ["localhost:8443"]

    with HTTPProxy() as proxy:
        through_http = observed(f"http://{proxy.url_host}")
        assert proxy.tunnels == ["localhost:8443"]

    assert direct == through_socks == through_http


def test_unknown_proxy_scheme_is_rejected():
    with pytest.raises(curlpro.CurlProError, match="unsupported proxy scheme"):
        with curlpro.Session(proxy="ftp://127.0.0.1:21") as s:
            s.get(TARGET)
