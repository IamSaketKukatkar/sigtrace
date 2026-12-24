from __future__ import annotations

import base64
import json

import pytest
from conftest import entry, minimal_har

from sigtrace.har import HarError, load_captures


def _write(tmp_path, data, name="t.har"):
    p = tmp_path / name
    p.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
    return str(p)


def test_basic_har(tmp_path):
    data = minimal_har([entry("https://x.test/a?q=1", [{"name": "Host", "value": "x.test"}])])
    caps, warns = load_captures(_write(tmp_path, data))
    assert len(caps) == 1
    assert caps[0].host == "x.test"
    assert caps[0].path == "/a"
    assert caps[0].query == [("q", "1")]
    assert warns == []


def test_malformed_entry_is_skipped(tmp_path):
    data = minimal_har(
        [
            entry("https://x.test/a", []),
            {"startedDateTime": "bad", "request": "not-an-object"},
            "a string entry",
        ]
    )
    caps, warns = load_captures(_write(tmp_path, data))
    assert len(caps) == 1
    assert len(warns) == 2


def test_http2_pseudo_headers(tmp_path):
    headers = [
        {"name": ":method", "value": "POST"},
        {"name": ":path", "value": "/api?z=9"},
        {"name": ":authority", "value": "h2.test"},
        {"name": "accept", "value": "*/*"},
    ]
    data = minimal_har(
        [
            {
                "startedDateTime": "2026-12-24T00:00:00Z",
                "request": {"method": "", "url": "", "headers": headers},
            }
        ]
    )
    caps, _ = load_captures(_write(tmp_path, data))
    c = caps[0]
    assert c.method == "POST"
    assert c.host == "h2.test"
    assert c.path == "/api"
    assert ("z", "9") in c.query
    assert all(not n.startswith(":") for n, _ in c.headers)


def test_base64_body(tmp_path):
    raw = json.dumps({"k": "v"}).encode()
    post = {"mimeType": "application/json", "text": base64.b64encode(raw).decode(), "encoding": "base64"}
    data = minimal_har([entry("https://x.test/a", [], method="POST", post=post)])
    caps, _ = load_captures(_write(tmp_path, data))
    assert json.loads(caps[0].body) == {"k": "v"}


def test_binary_body_does_not_crash(tmp_path):
    post = {
        "mimeType": "application/octet-stream",
        "text": base64.b64encode(bytes([0, 1, 2, 255, 254])).decode(),
        "encoding": "base64",
    }
    data = minimal_har([entry("https://x.test/a", [], method="POST", post=post)])
    caps, _ = load_captures(_write(tmp_path, data))
    assert caps[0].body  # kept, not dropped


def test_duplicate_headers_kept(tmp_path):
    headers = [{"name": "X-H", "value": "a"}, {"name": "X-H", "value": "b"}]
    data = minimal_har([entry("https://x.test/a", headers)])
    caps, _ = load_captures(_write(tmp_path, data))
    vals = [v for n, v in caps[0].headers if n.lower() == "x-h"]
    assert vals == ["a", "b"]


def test_crlf_and_bom(tmp_path):
    data = "﻿" + json.dumps(minimal_har([entry("https://x.test/a", [])])).replace("\n", "\r\n")
    caps, _ = load_captures(_write(tmp_path, data))
    assert len(caps) == 1


def test_not_json(tmp_path):
    with pytest.raises(HarError):
        load_captures(_write(tmp_path, "{not json", name="bad.har"))


def test_directory_is_error(tmp_path):
    with pytest.raises(HarError):
        load_captures(str(tmp_path))


def test_size_cap(tmp_path):
    data = minimal_har([entry("https://x.test/a", [])])
    with pytest.raises(HarError):
        load_captures(_write(tmp_path, data), max_bytes=5)


def test_mitmproxy_list(tmp_path):
    data = [
        {"method": "GET", "url": "https://m.test/p", "headers": {"A": "1"}, "timestamp_start": 1700000000.0},
        {"request": {"method": "GET", "url": "https://m.test/p", "headers": [["B", "2"]]}},
    ]
    caps, _ = load_captures(_write(tmp_path, data, name="m.json"))
    assert len(caps) == 2
    assert caps[0].host == "m.test"


def test_unicode_values(tmp_path):
    headers = [{"name": "X-Emoji", "value": "héllo-😀"}]
    data = minimal_har([entry("https://x.test/a", headers)])
    caps, _ = load_captures(_write(tmp_path, data))
    assert caps[0].headers[0][1] == "héllo-😀"
