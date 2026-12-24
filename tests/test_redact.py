from __future__ import annotations

import json

from conftest import entry, minimal_har

from sigtrace.redact import REDACTED, looks_secret, redact_har, redact_value


def test_looks_secret_names():
    assert looks_secret("Authorization", "Bearer abc")
    assert looks_secret("cookie", "x=y")
    assert looks_secret("x-session-token", "whatever")
    assert not looks_secret("content-type", "application/json")


def test_looks_secret_jwt_value():
    jwt = "aaaaaaaa.bbbbbbbb.cccccccc"
    assert looks_secret("x-thing", jwt)


def test_redact_value_keeps_prefix():
    out = redact_value("supersecretvalue12345")
    assert out.startswith("supe") and "redacted" in out


def test_redact_har_headers_cookies_body():
    e = entry(
        "https://x.test/a",
        [{"name": "Authorization", "value": "Bearer tok"}, {"name": "Accept", "value": "*/*"}],
        method="POST",
        post={"mimeType": "application/json", "text": json.dumps({"password": "hunter2", "q": "ok"})},
    )
    e["request"]["cookies"] = [{"name": "session", "value": "deadbeef"}]
    data = minimal_har([e])
    count = redact_har(data)
    assert count >= 2
    req = data["log"]["entries"][0]["request"]
    assert req["headers"][0]["value"] == REDACTED
    assert req["headers"][1]["value"] == "*/*"
    body = json.loads(req["postData"]["text"])
    assert body["password"] == REDACTED and body["q"] == "ok"


def test_redact_har_no_log():
    assert redact_har({}) == 0
