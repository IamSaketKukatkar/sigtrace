from __future__ import annotations

import datetime as _dt

from sigtrace.classify import analyse_endpoint, group_by_endpoint
from sigtrace.har import load_captures
from sigtrace.model import Capture, FieldKind


def _caps_from(values_per_field, times=None, sessions=None, n=4):
    caps = []
    for i in range(n):
        headers = [(name, vals[i]) for name, vals in values_per_field.items()]
        caps.append(
            Capture(
                method="GET",
                url="https://x.test/a",
                scheme="https",
                host="x.test",
                path="/a",
                headers=headers,
                started_at=(times[i] if times else None),
                source=f"{(sessions[i] if sessions else 's')}.har#{i}",
            )
        )
    return caps


def _field(analysis, name):
    for f in analysis.fields:
        if f.name == name:
            return f
    raise AssertionError(f"no field {name}")


def test_constant_and_random():
    caps = _caps_from(
        {"x-const": ["v", "v", "v", "v"], "x-rand": ["a1b2c3d4", "e5f6a7b8", "99887766", "12345678"]}
    )
    a = analyse_endpoint(caps)
    assert _field(a, "x-const").kind is FieldKind.CONSTANT
    assert _field(a, "x-rand").kind is FieldKind.RANDOM


def test_timestamp_with_skew():
    base = _dt.datetime(2026, 1, 1, tzinfo=_dt.UTC)
    times = [base + _dt.timedelta(seconds=i) for i in range(4)]
    vals = [str(int(t.timestamp())) for t in times]
    caps = _caps_from({"x-ts": vals}, times=times)
    f = _field(analyse_endpoint(caps), "x-ts")
    assert f.kind is FieldKind.TIMESTAMP
    assert "skew" in f.detail


def test_counter():
    caps = _caps_from({"seq": ["5", "6", "7", "8"]})
    assert _field(analyse_endpoint(caps), "seq").kind is FieldKind.COUNTER


def test_per_session():
    caps = _caps_from(
        {"sid": ["AAA", "AAA", "BBB", "BBB"]},
        sessions=["s1", "s1", "s2", "s2"],
    )
    assert _field(analyse_endpoint(caps), "sid").kind is FieldKind.PER_SESSION


def test_group_by_endpoint_separates_paths():
    c1 = Capture("GET", "https://x.test/a", "https", "x.test", "/a", source="f#0")
    c2 = Capture("GET", "https://x.test/b", "https", "x.test", "/b", source="f#1")
    groups = group_by_endpoint([c1, c2])
    assert len(groups) == 2


def test_single_capture_note():
    caps = _caps_from({"x": ["v"]}, n=1)
    a = analyse_endpoint(caps)
    assert any("one capture" in n for n in a.notes)


def test_lab_t1_structure(lab_har):
    caps, _ = load_captures(lab_har("t1-b64", n=8, seed=3))
    a = analyse_endpoint(caps, show_raw=True)
    sig = _field(a, "x-sig")
    assert sig.decoded is not None and sig.decoded.codec in ("base64", "base64url")
    assert "constant" in sig.detail and "timestamp" in sig.detail


def test_lab_t3_derived(lab_har):
    caps, _ = load_captures(lab_har("t3-hmac", n=8, seed=3))
    a = analyse_endpoint(caps, show_raw=True)
    sig = _field(a, "x-sig")
    assert sig.kind is FieldKind.DERIVED
    assert sig.derivation is not None and sig.derivation.scheme == "hmac"


def test_lab_control_no_derivation(lab_har):
    caps, _ = load_captures(lab_har("control", n=8, seed=3))
    sig = _field(analyse_endpoint(caps, show_raw=True), "x-sig")
    assert sig.kind is not FieldKind.DERIVED
