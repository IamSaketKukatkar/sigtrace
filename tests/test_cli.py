from __future__ import annotations

import json

import pytest

from sigtrace.cli import main
from sigtrace.lab import LabConfig, make_har


def _har(tmp_path, tier, seed=1, n=8):
    p = tmp_path / f"{tier}.har"
    p.write_text(json.dumps(make_har(LabConfig.random_for(tier, seed), n, seed=seed)), encoding="utf-8")
    return str(p)


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert "sigtrace" in capsys.readouterr().out


def test_analyze_terminal(tmp_path, capsys):
    code = main(["analyze", _har(tmp_path, "t1-b64")])
    assert code == 0
    assert "x-sig" in capsys.readouterr().out


def test_analyze_json_stdout(tmp_path, capsys):
    code = main(["analyze", _har(tmp_path, "t3-hmac"), "--json", "-"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["endpoints"]


def test_analyze_html_file(tmp_path):
    out = tmp_path / "r.html"
    main(["analyze", _har(tmp_path, "t2-xor"), "--html", str(out)])
    assert "Content-Security-Policy" in out.read_text(encoding="utf-8")


def test_redact_roundtrip(tmp_path, capsys):
    har = make_har(LabConfig.random_for("t3-hmac", 1), 3)
    har["log"]["entries"][0]["request"]["headers"].append({"name": "Authorization", "value": "Bearer X"})
    p = tmp_path / "in.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    out = tmp_path / "out.har"
    assert main(["redact", str(p), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "Bearer X" not in text and "<redacted>" in text


def test_codegen_to_file(tmp_path):
    out = tmp_path / "replay.py"
    assert main(["codegen", _har(tmp_path, "t3-hmac"), "--out", str(out)]) == 0
    assert "def send" in out.read_text(encoding="utf-8")


def test_lab_capture_to_file(tmp_path):
    out = tmp_path / "c.har"
    assert main(["lab", "capture", "--tier", "t1-b64", "--count", "4", "--out", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["log"]["entries"]) == 4


def test_bad_numeric_flag(tmp_path):
    with pytest.raises(SystemExit) as e:
        main(["analyze", _har(tmp_path, "t1-b64"), "--max-ops", "0"])
    assert e.value.code == 2


def test_missing_file():
    assert main(["analyze", "/no/such/file.har"]) == 2


def test_fail_on_unknown_gate(tmp_path, capsys):
    # A field that changes with repeated values, explainable by nothing.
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
    code = main(["analyze", str(p), "--fail-on-unknown", "--json", "-"])
    assert code == 1


def test_gate_passes_when_explained(tmp_path):
    assert main(["analyze", _har(tmp_path, "t3-hmac"), "--fail-on-unknown", "--json", "-"]) == 0


@pytest.mark.parametrize("port", ["99999", "-1", "abc"])
def test_lab_serve_rejects_a_bad_port(port, capsys):
    with pytest.raises(SystemExit) as e:
        main(["lab", "serve", "--port", port])
    assert e.value.code == 2
    assert "port" in capsys.readouterr().err
