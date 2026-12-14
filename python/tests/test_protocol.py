"""Protocol and profile headers — per individual request."""

from __future__ import annotations

import asyncio
import re
import time

import curlpro
import pytest
from curlpro.session import _protocol

from rawserver import RawHeaderServer


@pytest.fixture
def server():
    # The stand server advertises http/1.1 only: it shows both the forcing to 1.1
    # and the refusal when a request demands h2.
    with RawHeaderServer(persistent=True) as srv:
        yield srv


def test_names_are_forgiving():
    assert _protocol(None) == ""
    assert _protocol("http/1.1") == _protocol(1.1) == _protocol("h1") == "http1"
    assert _protocol("h2") == _protocol(2) == _protocol("HTTP/2") == "h2"
    assert _protocol("h3") == _protocol(3) == _protocol("http3") == "h3"
    with pytest.raises(ValueError, match="protocol"):
        _protocol("spdy")


def test_http1_forced_per_request(server):
    with curlpro.Session(verify=False) as s:
        r = s.get(server.url, protocol="1.1")
    assert r.status == 200 and r.proto == "HTTP/1.1"


def test_h2_on_http1_server_fails_clearly(server):
    """Travelling over HTTP/1.1 in silence is not allowed: the request asked for h2."""
    with curlpro.Session(verify=False) as s:
        with pytest.raises(curlpro.CurlProError, match=re.escape("http/1.1")):
            s.get(server.url, protocol=2)


def test_h3_needs_the_profile_section(server):
    with curlpro.Session("chrome-150-macos", verify=False) as s:
        with pytest.raises(curlpro.CurlProError, match="http3"):
            s.get(server.url, protocol="h3")


def test_h3_through_proxy_is_refused(server):
    """QUIC does not pass through CONNECT; going direct in silence would reveal the address."""
    with curlpro.Session(verify=False, proxy="http://127.0.0.1:9") as s:
        with pytest.raises(curlpro.CurlProError, match="proxy"):
            s.get(server.url, protocol="h3")


def test_stream_takes_the_protocol_too(server):
    with curlpro.Session(verify=False) as s:
        with s.stream("GET", server.url, protocol="http1") as r:
            assert r.status == 200 and r.proto == "HTTP/1.1"
            assert r.read()


def test_async_session_takes_the_protocol_too(server):
    async def run():
        async with curlpro.AsyncSession(verify=False) as s:
            with pytest.raises(curlpro.CurlProError, match=re.escape("http/1.1")):
                await s.get(server.url, protocol="h2")
            assert (await s.get(server.url, protocol="http1")).status == 200

    asyncio.run(run())


def sent(response) -> list[str]:
    """The header names that reached the wire."""
    return [line.split(":", 1)[0].lower() for line in response.json()["raw"] if ":" in line]


def test_default_headers_switch_both_ways(server):
    """The session sets the default, a request overrides it either way."""
    with curlpro.Session(verify=False, force_http1=True, default_headers=False) as s:
        assert "sec-fetch-site" not in sent(s.get(server.url))
        assert "sec-fetch-site" in sent(s.get(server.url, default_headers=True))

    with curlpro.Session(verify=False, force_http1=True) as s:
        assert "sec-fetch-site" in sent(s.get(server.url))
        bare = sent(s.get(server.url, headers={"x-only": "1"}, default_headers=False))
    assert "x-only" in bare
    assert "sec-fetch-site" not in bare


def test_disabled_headers_do_not_leak_into_the_next_request(server):
    """Switching off applies to one request, not to the session."""
    with curlpro.Session(verify=False, force_http1=True) as s:
        s.get(server.url, default_headers=False)
        assert "sec-fetch-site" in sent(s.get(server.url))


# --- against a live server ----------------------------------------------------
#
# The same protocol switches are covered on loopback by
# internal/client/protocol_switch_test.go when the public service is unreachable.

LIVE = "https://cloudflare-quic.com/"


@pytest.fixture(scope="module")
def live_quic(require_quic, http3_target):
    url, options = http3_target(LIVE)
    if url == LIVE:
        require_quic(url)
    return url, options


@pytest.mark.network
def test_forced_protocol_beats_alt_svc(live_quic):
    """The site advertised h3 and the client upgraded — but a request may stay on h2.

    Disable DNS HTTPS records to isolate the upgrade advertised via Alt-Svc.
    """
    url, options = live_quic
    with curlpro.Session("chrome-151-windows", **dict(options, dns="off")) as s:
        first = s.get(url)
        assert first.proto == "HTTP/2.0"
        assert "h3=" in (first.header("alt-svc") or "")
        # The first follow-up starts QUIC in the background. Three immediate
        # responses can all arrive on the existing h2 connection before it opens.
        protos = []
        for delay in (0, 0.25, 0.75):
            if delay:
                time.sleep(delay)
            protos.append(s.get(url).proto)
            if protos[-1] == "HTTP/3.0":
                break
        assert "HTTP/3.0" in protos, f"no request went over QUIC after Alt-Svc: {protos}"
        assert s.get(url, protocol="h2").proto == "HTTP/2.0"
        assert s.get(url, protocol=1.1).proto == "HTTP/1.1"
        assert s.get(url, protocol=3).proto == "HTTP/3.0"


@pytest.mark.network
def test_an_ech_origin_takes_http3_with_ech(live_quic, http3_target):
    """cloudflare-quic.com publishes alpn=h3 and an ECH configuration in its
    HTTPS record. Since 0.19 the record's QUIC connection carries ECH, as
    Chrome's does, raced against TCP; where the network drops ECH (Russia's
    does, to every Cloudflare site) both are made again without it. Python
    cannot tell the networks apart, so which protocol carries a request may
    differ — but every request must arrive, and HTTP/3 asked for outright
    arrives over HTTP/3."""
    url, options = http3_target(LIVE, ech=True)
    with curlpro.Session("chrome-151-windows", **options) as s:
        protos = [s.get(url).proto for _ in range(3)]
        assert set(protos) <= {"HTTP/2.0", "HTTP/3.0"}, protos
        assert s.get(url, protocol="h3").proto == "HTTP/3.0", "an explicit protocol still wins"


@pytest.mark.network
def test_h3_without_waiting_for_alt_svc(live_quic):
    """The instruction works on the very first request, before any Alt-Svc."""
    url, options = live_quic
    with curlpro.Session("chrome-151-windows", **options) as s:
        assert s.get(url, protocol="h3").proto == "HTTP/3.0"


@pytest.mark.network
def test_request_can_step_back_from_session_http3(live_quic):
    url, options = live_quic
    with curlpro.Session("chrome-151-windows", http3=True, **options) as s:
        assert s.get(url, protocol="http1").proto == "HTTP/1.1"
        assert s.get(url).proto == "HTTP/3.0"
