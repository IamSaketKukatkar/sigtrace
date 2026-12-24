from __future__ import annotations

import ast
import datetime as _dt
import json
import subprocess
import sys
import threading

from sigtrace import codegen
from sigtrace.classify import analyse_endpoint
from sigtrace.har import load_captures
from sigtrace.lab import LabConfig, make_server


def _script_for(lab_har, tier, base_url):
    caps, _ = load_captures(lab_har(tier, n=8, seed=4))
    analysis = analyse_endpoint(caps, show_raw=True)
    return codegen.generate(analysis, caps[0], base_url=base_url), analysis


def test_generated_script_is_valid_python(lab_har):
    script, _ = _script_for(lab_har, "t3-hmac", "https://CHANGE-ME.example")
    ast.parse(script)  # raises SyntaxError if malformed
    assert "def sign_x_sig" in script
    assert "hmac" in script


def test_stub_when_no_construction(tmp_path):
    # A field that changes with repeated values has no rule -> emit a TODO stub.
    def e(val):
        return {
            "startedDateTime": "2026-12-24T12:00:00Z",
            "request": {
                "method": "GET",
                "url": "https://x.test/a",
                "headers": [{"name": "x-weird", "value": val}, {"name": "host", "value": "x.test"}],
            },
        }

    har = {"log": {"version": "1.2", "entries": [e("A"), e("B"), e("A"), e("B")]}}
    p = tmp_path / "weird.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    caps, _ = load_captures(str(p))
    analysis = analyse_endpoint(caps, show_raw=True)
    script = codegen.generate(analysis, caps[0])
    ast.parse(script)
    assert "TODO" in script  # changing field with no rule is flagged


def test_control_regenerates_random(lab_har):
    # The control signature is genuinely random; the script regenerates it.
    script, _ = _script_for(lab_har, "control", "https://CHANGE-ME.example")
    ast.parse(script)
    assert "secrets.token_hex" in script


def test_generated_replay_accepted_by_lab(lab_har, tmp_path):
    cfg = LabConfig.random_for("t3-hmac", 4)
    server = make_server(cfg, 0)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Capture against the SAME config the server runs, then codegen + run.
        from sigtrace.lab import make_har

        har = make_har(cfg, 8, seed=4)
        p = tmp_path / "cap.har"
        p.write_text(json.dumps(har), encoding="utf-8")
        caps, _ = load_captures(str(p))
        analysis = analyse_endpoint(caps, show_raw=True)
        script = codegen.generate(analysis, caps[0], base_url=f"http://{host}:{port}")
        script_path = tmp_path / "replay.py"
        script_path.write_text(script, encoding="utf-8")
        out = subprocess.run([sys.executable, str(script_path)], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip().startswith("200"), out.stdout + out.stderr
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# keep import used (freshness window relies on current time)
assert _dt
