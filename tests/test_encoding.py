from __future__ import annotations

import base64
import gzip
import json

from sigtrace.encoding import (
    describe_alphabet,
    peel,
    shannon_entropy,
    split_delimited,
    try_base64,
    try_hex,
    try_jwt,
)


def test_hex_roundtrip():
    d = try_hex("68656c6c6f20776f726c64")
    assert d is not None and d.inner == "hello world"


def test_hex_rejects_odd_and_short():
    assert try_hex("abc") is None
    assert try_hex("zz") is None


def test_base64_decodes_text():
    v = base64.b64encode(b"random-CONST-12345").decode()
    d = try_base64(v)
    assert d is not None and d.inner == "random-CONST-12345"


def test_base64_rejects_binary_garbage():
    # Random bytes rarely decode to printable text; should not be claimed.
    assert try_base64("aGVsbG8K") is not None  # "hello\n" is printable, accepted
    assert try_base64("++++") is None


def test_jwt_header_and_claims():
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    )
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "42"}).encode()).decode().rstrip("=")
    token = f"{header}.{payload}.sig"
    d = try_jwt(token)
    assert d is not None
    assert d.codec == "jwt"
    assert "HS256" in d.detail
    assert "not verified" in d.detail


def test_gzip_via_peel():
    raw = gzip.compress(b'{"a": 1}')
    layer = peel(raw.decode("latin-1"))
    assert layer is not None and layer.codec == "gzip"


def test_peel_layered_base64_of_hex():
    inner = "48656c6c6f"  # hex of "Hello"
    outer = base64.b64encode(inner.encode()).decode()
    layer = peel(outer)
    assert layer is not None
    assert layer.codec == "base64"
    assert layer.children and layer.children[0].codec == "hex"


def test_peel_returns_none_for_plain():
    assert peel("just some words") is None


def test_entropy_and_alphabet():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") > 1.9
    assert describe_alphabet("deadbeef") == "lowercase hex"
    assert describe_alphabet("1234") == "digits"


def test_split_delimited():
    vals = ["a-b-c", "x-y-z", "1-2-3"]
    assert split_delimited(vals) == ("-", 3)
    assert split_delimited(["abc", "xyz"]) is None
