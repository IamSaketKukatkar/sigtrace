from __future__ import annotations

import json

from sigtrace import report
from sigtrace.classify import analyse_endpoint
from sigtrace.har import load_captures
from sigtrace.reports import html


def _analyses(lab_har, tier):
    caps, _ = load_captures(lab_har(tier, n=8, seed=2))
    return [analyse_endpoint(caps, show_raw=False)]


def test_json_is_valid_and_structured(lab_har):
    out = report.to_json(_analyses(lab_har, "t3-hmac"))
    data = json.loads(out)
    assert data["sigtrace"] == "0.1.0"
    assert data["endpoints"][0]["fields"]


def test_terminal_contains_kinds(lab_har):
    text = report.to_terminal(_analyses(lab_har, "t1-b64")[0])
    assert "timestamp" in text
    assert "x-sig" in text


def test_html_has_csp_and_escapes(lab_har):
    out = html.render(_analyses(lab_har, "t2-xor"))
    assert "Content-Security-Policy" in out
    assert "script-src" not in out.split("Content-Security-Policy")[0]
    assert "default-src 'none'" in out
    assert "<script" not in out.lower()
    assert 'class="tw"' in out


def test_html_escapes_malicious_field_name():
    from sigtrace.model import Analysis, FieldKind, FieldResult, Location

    a = Analysis(method="GET", host="x.test", path="/a", n_captures=2)
    a.fields.append(
        FieldResult(
            location=Location.HEADER,
            name="<script>alert(1)</script>",
            kind=FieldKind.CONSTANT,
            sample="<img src=x>",
        )
    )
    out = html.render([a])
    assert "<script>alert(1)" not in out
    assert "&lt;script&gt;" in out


def test_redaction_default(lab_har):
    caps, _ = load_captures(lab_har("t3-hmac", n=8, seed=2))
    a = analyse_endpoint(caps, show_raw=False)
    sig = next(f for f in a.fields if f.name == "x-sig")
    assert sig.redacted and "redacted" in sig.sample
