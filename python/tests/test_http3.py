"""HTTP/3 checks.

The fingerprint is compared with real Chrome: quic.browserleaks.com returns
h3_text, which for Chrome 144 looks exactly like CHROME_H3.
"""

from __future__ import annotations

import pytest

import curlpro

ORACLE = "https://quic.browserleaks.com/fp"

# The baseline captured from a real Chrome 144.
CHROME_H3 = "1:65536;6:262144;7:100;51:1;GREASE|GREASE|984832|m,a,s,p"


pytestmark = pytest.mark.network


@pytest.fixture(scope="module")
def live_quic(require_quic, http3_target):
    url, options = http3_target(ORACLE)
    if url == ORACLE:
        require_quic(url)
    return url, options


# The sessions here ignore the environment's proxy (trust_env=False): HTTP/3
# cannot go through an http:// one, and a machine with HTTPS_PROXY set failed
# the whole module on configuration rather than on anything about QUIC.


def test_http3_negotiated(live_quic):
    url, options = live_quic
    with curlpro.Session(http3=True, **options) as s:
        r = s.get(url)
    assert r.status == 200
    assert r.proto.startswith("HTTP/3")


def test_http3_fingerprint_matches_chrome(live_quic):
    url, options = live_quic
    with curlpro.Session(http3=True, **options) as s:
        body = s.get(url).json()
    assert body["h3_text"] == CHROME_H3


def test_http3_fingerprint_is_stable(live_quic, require_quic):
    """The fingerprint must not change from request to request.

    Catches two races that have already happened: the control stream going out in
    parallel with the request, and PRIORITY_UPDATE sent once instead of per
    request.
    """
    seen = set()
    url, options = live_quic
    with curlpro.Session(http3=True, **options) as s:
        for _ in range(4):
            try:
                seen.add(s.get(url).json()["h3_text"])
            except curlpro.Timeout:
                # A dead connection to a working service is a real failure.
                if seen:
                    assert seen == {CHROME_H3}, f"the fingerprint is unstable: {seen}"
                if url == ORACLE:
                    require_quic(url)
                raise
    assert seen == {CHROME_H3}, f"the fingerprint is unstable: {seen}"


def test_ja4_marks_quic_transport(live_quic):
    """JA4 over QUIC starts with 'q', over TCP with 't'."""
    url, options = live_quic
    with curlpro.Session(http3=True, **options) as s:
        quic_ja4 = s.get(url).json()["ja4"]
    assert quic_ja4.startswith("q13d"), quic_ja4


def test_http3_requires_profile_support():
    """A profile without an http3 section must not quietly fall back to TCP."""
    with pytest.raises(curlpro.CurlProError, match="no http3 section"):
        curlpro.Session("firefox-144-macos", http3=True, trust_env=False)


def test_brotli_response_is_decompressed(live_quic):
    """The profile advertises br and zstd — so the response must be decodable.

    Before decompression existed this request returned compressed bytes and JSON
    parsing failed on the first character.
    """
    url, options = live_quic
    with curlpro.Session(http3=True, **options) as s:
        r = s.get(url)
    assert r.json()["h3_text"]  # it parsed, so it was decompressed
