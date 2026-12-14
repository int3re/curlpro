"""Compare library profiles with the independent HTTP/2 capture stand."""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("name,recording,connections", [
    ("httpclient-21-jdk", "jdk-21", range(1, 6)),
    ("nethttp-1.27-go", "nethttp-1.27", range(1, 6)),
    ("httpx-0.28.1-python314", "httpx-0.28.1", range(1, 6)),
    ("okhttp-4.12-jvm", "okhttp-4.12", range(1, 4)),
    ("okhttp-4.12-conscrypt", "okhttp-4.12", range(4, 7)),
])
def test_library_opening_matches_independent_capture(name, recording, connections):
    profile = json.loads((ROOT / "profiles" / f"{name}.json").read_text("utf-8"))
    capture = ROOT / "capture" / "h2open" / f"{recording}-h2.json"
    samples = [r for r in json.loads(capture.read_text("utf-8")) if r["conn"] in connections]
    assert sorted(r["conn"] for r in samples) == list(connections)
    assert "source" not in profile and "based_on" not in profile
    h2 = profile["http2"]
    expected = [f'{s["id"]}:{s["value"]}' for s in h2["settings"]]
    headers = profile["headers"]
    for sample in samples:
        opening = sample["h2_opening"]
        assert opening[0]["type"] == "SETTINGS" and opening[0]["settings"] == expected
        assert opening[1]["type"] == "WINDOW_UPDATE"
        assert opening[1]["increment"] == h2["connection_window_update"]
        # The server may have sent SETTINGS early enough for the client to ACK.
        first = next(frame for frame in opening if frame["type"] == "HEADERS")
        assert first["stream"] == h2.get("first_stream_id", 1)
        assert "priority" not in first and h2["stream_weight"] == 0
        fields = [line.split(": ", 1) for line in sample["headers"]]
        assert [k for k, _ in fields if k.startswith(":")] == h2["pseudo_order"]
        assert [pair for pair in fields if not pair[0].startswith(":")] == [
            [h["key"], headers["user_agent"] if h["key"] == "user-agent" else h["value"]]
            for h in headers["order"] if h["key"] != "cookie"
        ]
