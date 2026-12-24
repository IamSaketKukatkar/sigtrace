from __future__ import annotations

import datetime as _dt
import json
import threading
import urllib.request

import pytest

from sigtrace.lab import (
    SIG_HEADER,
    TOKEN_HEADER,
    TS_HEADER,
    LabConfig,
    SignContext,
    make_har,
    make_server,
    sign,
    verify,
)


@pytest.mark.parametrize("tier", ["t1-b64", "t2-xor", "t3-hmac", "t4-nonce", "t5-vm"])
def test_sign_is_deterministic(tier):
    cfg = LabConfig.random_for(tier, 1)
    ctx = SignContext("POST", "/p", "1000", "rand", cfg.hmac_key, "nonce1")
    assert sign(cfg, ctx) == sign(cfg, ctx)


def test_verify_accepts_valid_and_rejects_tampered():
    cfg = LabConfig.random_for("t2-xor", 2)
    now = int(_dt.datetime.now(tz=_dt.UTC).timestamp() * 1000)
    ctx = SignContext("POST", "/p", str(now), "", cfg.hmac_key, "")
    good = sign(cfg, ctx)
    assert verify(cfg, ctx, good, now_ms=now)[0] is True
    assert verify(cfg, ctx, good + "00", now_ms=now)[0] is False


def test_verify_rejects_stale():
    cfg = LabConfig.random_for("t2-xor", 2)
    ctx = SignContext("POST", "/p", "1000", "", cfg.hmac_key, "")
    now = int(_dt.datetime.now(tz=_dt.UTC).timestamp() * 1000)
    assert verify(cfg, ctx, sign(cfg, ctx), now_ms=now)[0] is False


def test_make_har_shape():
    har = make_har(LabConfig.random_for("t1-b64", 1), 5)
    assert har["log"]["version"] == "1.2"
    assert len(har["log"]["entries"]) == 5


def test_loopback_server_roundtrip():
    cfg = LabConfig.random_for("t3-hmac", 7)
    server = make_server(cfg, 0)
    host, port = server.server_address[:2]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        path = "/api/v1/search"
        now = int(_dt.datetime.now(tz=_dt.UTC).timestamp() * 1000)
        ctx = SignContext("POST", path, str(now), "", cfg.hmac_key, "")
        headers = {
            TS_HEADER: str(now),
            TOKEN_HEADER: cfg.hmac_key,
            SIG_HEADER: sign(cfg, ctx),
            "Content-Type": "application/json",
        }
        req = urllib.request.Request(
            f"http://{host}:{port}{path}", data=b"{}", headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read())
        assert resp.status == 200 and body["ok"] is True

        bad = urllib.request.Request(
            f"http://{host}:{port}{path}",
            data=b"{}",
            headers={**headers, SIG_HEADER: "deadbeef"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(bad, timeout=10)
        assert exc.value.code == 401
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=5)
