"""Checking multipart forms.

The form boundary is part of the fingerprint: Chrome sends ----WebKitFormBoundary
plus 16 letters and digits, Firefox 135 and later ----geckoformboundary plus hex,
older Firefox a run of dashes with digits. A style that does not match the
User-Agent is an anomaly in itself, so it is checked as well. A loopback
HTTP server parses the actual multipart bytes independently of curlPro.
"""

from __future__ import annotations

import base64
import json
import re
import threading
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import curlpro

class MultipartEndpoint(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        content_type = self.headers.get("Content-Type", "")
        message = BytesParser(policy=policy.default).parsebytes(
            ("Content-Type: " + content_type + "\r\nMIME-Version: 1.0\r\n\r\n").encode("ascii") + body)
        forms, files, raw_files = {}, {}, {}
        assert message.is_multipart(), "request was not a multipart message"
        assert not message.defects, message.defects
        for part in message.iter_parts():
            name = part.get_param("name", header="Content-Disposition")
            payload = part.get_payload(decode=True)
            if part.get_filename() is not None:
                files[name] = payload.decode("utf-8", errors="replace")
                raw_files[name] = base64.b64encode(payload).decode("ascii")
            else:
                forms[name] = payload.decode("utf-8")
        data = json.dumps({"form": forms, "files": files, "raw_files": raw_files,
                           "headers": {"Content-Type": content_type}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def endpoint():
    server = ThreadingHTTPServer(("127.0.0.1", 0), MultipartEndpoint)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/post"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _json(resp):
    assert resp.status == 200
    return resp.json()


def test_fields_only(endpoint):
    with curlpro.Session() as s:
        got = _json(s.post(endpoint, fields={"a": "1", "b": "two"}))
    assert got["form"] == {"a": "1", "b": "two"}


def test_file_upload(endpoint):
    with curlpro.Session() as s:
        got = _json(s.post(endpoint, files={"doc": ("note.txt", b"hello")}))
    assert got["files"]["doc"] == "hello"


def test_binary_file_survives_roundtrip(endpoint):
    """Binary content must not be damaged on the way."""
    blob = bytes(range(256)) * 8
    with curlpro.Session() as s:
        got = _json(s.post(endpoint, files={"bin": ("blob.bin", blob)}))
    assert base64.b64decode(got["raw_files"]["bin"]) == blob
    assert got["headers"]["Content-Type"].startswith("multipart/form-data; boundary=")
    assert got["files"]


def test_fields_and_files_together(endpoint):
    with curlpro.Session() as s:
        got = _json(s.post(
            endpoint,
            fields={"title": "report"},
            files={"doc": ("a.txt", b"body", "text/plain")},
        ))
    assert got["form"]["title"] == "report"
    assert got["files"]["doc"] == "body"


def test_chrome_boundary_style(endpoint):
    with curlpro.Session("chrome-151-windows") as s:
        ct = _json(s.post(endpoint, fields={"a": "1"}))["headers"]["Content-Type"]
    boundary = ct.split("boundary=")[1]
    assert re.fullmatch(r"----WebKitFormBoundary[A-Za-z0-9]{16}", boundary), boundary


def test_firefox_boundary_style(endpoint):
    with curlpro.Session("firefox-144-macos") as s:
        got = _json(s.post(endpoint, fields={"a": "1"}))
    boundary = got["headers"]["Content-Type"].split("boundary=")[1]
    assert re.fullmatch(r"----geckoformboundary[0-9a-f]{2,32}", boundary), boundary
    assert got["form"] == {"a": "1"}


def test_firefox_before_135_boundary_style(endpoint):
    with curlpro.Session("firefox-133-windows") as s:
        got = _json(s.post(endpoint, fields={"a": "1"}))
    boundary = got["headers"]["Content-Type"].split("boundary=")[1]
    assert re.fullmatch(r"-{27}\d{3,30}", boundary), boundary
    assert got["form"] == {"a": "1"}


def test_boundary_is_unique_per_request(endpoint):
    with curlpro.Session() as s:
        first = _json(s.post(endpoint, fields={"a": "1"}))["headers"]["Content-Type"]
        second = _json(s.post(endpoint, fields={"a": "1"}))["headers"]["Content-Type"]
    assert first != second, "the form boundary repeats between requests"


def test_multipart_conflicts_with_data(endpoint):
    with curlpro.Session() as s:
        with pytest.raises(ValueError, match="cannot be combined"):
            s.post(endpoint, fields={"a": "1"}, data=b"x")
