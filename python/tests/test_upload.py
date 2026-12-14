"""Streaming uploads of the body."""

from __future__ import annotations

import hashlib
import os

import pytest

import curlpro

pytestmark = pytest.mark.network


def _json(resp):
    """httpbin's answer, or a skip when httpbin refused for its own reasons:
    it rate-limits per address (RateLimit headers), and CI runners share
    addresses — a 429 there says nothing about the client."""
    if resp.status in (429, 502, 503, 504):
        pytest.skip(f"httpbin.org answered {resp.status}: {resp.text[:120]}")
    return resp.json()


@pytest.fixture
def big_file(tmp_path):
    """A file noticeably larger than one would keep in memory without need."""
    path = tmp_path / "upload.bin"
    # httpbin.org runs go-httpbin now, which refuses bodies over 1 MiB.
    path.write_bytes(os.urandom(768 * 1024))
    yield path
    path.unlink(missing_ok=True)


def test_file_upload_sets_content_length(httpbin, big_file):
    """Without an explicit length the transport would switch to chunked, which a
    browser does not do when uploading a file — and that would show on the wire."""
    # Over somebody else's network the default 30 s is not always enough, and
    # this test is about Content-Length, not about httpbin's throughput.
    with curlpro.Session(timeout=120) as s:
        h = _json(s.post("https://httpbin.org/post", body_file=big_file))["headers"]
    assert h.get("Content-Length") == str(big_file.stat().st_size)
    assert "Transfer-Encoding" not in h


def test_file_content_arrives_intact(httpbin, tmp_path):
    path = tmp_path / "small.bin"
    payload = bytes(range(256)) * 4
    path.write_bytes(payload)
    try:
        with curlpro.Session() as s:
            got = _json(s.post("https://httpbin.org/post", body_file=path))
        # httpbin returns a binary body as a base64 data: URL.
        assert got["data"].startswith("data:application/octet-stream;base64,")
        import base64
        decoded = base64.b64decode(got["data"].split(",", 1)[1])
        assert hashlib.sha256(decoded).hexdigest() == hashlib.sha256(payload).hexdigest()
    finally:
        path.unlink(missing_ok=True)


def test_missing_file_reports_clearly():
    with curlpro.Session() as s:
        with pytest.raises(curlpro.CurlProError, match="request body"):
            s.post("https://httpbin.org/post", body_file="no-such-file.bin")


def test_body_file_conflicts_with_data(big_file):
    with curlpro.Session() as s:
        with pytest.raises(ValueError, match="cannot be combined"):
            s.post("https://httpbin.org/post", body_file=big_file, data=b"x")
