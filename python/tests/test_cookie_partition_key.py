"""Complete partition keys through the Python/JSON/C ABI boundary."""
import json

import curlpro
import pytest
from curlpro.cookies import format_netscape


KEYS = [
    {"top_level_site": "https://a.test"},
    {"top_level_site": "https://a.test", "has_cross_site_ancestor": True},
    {"opaque_id": "context-one", "has_cross_site_ancestor": True},
    {"opaque_id": "context-two", "has_cross_site_ancestor": True},
]


@pytest.mark.parametrize("selected", range(len(KEYS)))
def test_complete_key_export_preview_request(selected):
    with curlpro.Session("chrome-158-windows", cookie_partition=KEYS[selected], mode="fetch", page="https://a.test/") as s:
        for i, key in enumerate(KEYS):
            s.cookies.set("same", str(i), domain="a.test", secure=True, same_site="none", partition_key=key)
        records = s.cookies.export()
        assert len(records) == len(KEYS)
        assert not any(line and not line.startswith("#") for line in format_netscape(records).splitlines())
        s.cookies.clear()
        s.cookies.load(json.loads(json.dumps(records)))
        assert all(c.partition_key for c in s.cookies.all())

        def sent(**kw):
            return dict(s.headers_for("GET", "https://a.test/", **kw)).get("cookie", "")

        assert sent() == f"same={selected}"
        for i, key in enumerate(KEYS):
            assert sent(cookie_partition=key) == f"same={i}"
        assert sent(cookie_partition={}) == "same=0"


def test_invalid_partition_context_is_not_ignored():
    with pytest.raises(curlpro.ConfigurationError):
        curlpro.Session("chrome-158-windows", cookie_partition={"has_cross_site_ancestor": True})
    with curlpro.Session("chrome-158-windows") as s:
        with pytest.raises(curlpro.ConfigurationError):
            s.get("http://127.0.0.1:1/", cookie_partition={"opaque_id": "bad\0id"})
