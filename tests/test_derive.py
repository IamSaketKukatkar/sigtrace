from __future__ import annotations

import hashlib
import hmac

from sigtrace.derive import apply_derivation, search_derivation


def test_finds_sha256_hex():
    paths = ["/a", "/b", "/c"]
    ts = ["100", "200", "300"]
    target = [hashlib.sha256((p + t).encode()).hexdigest() for p, t in zip(paths, ts, strict=True)]
    atoms = {"path": paths, "ts": ts}
    d, _tried = search_derivation(target, atoms)
    assert d is not None
    assert d.algo == "sha256" and d.encoding == "hex" and d.scheme == "digest"
    assert set(d.inputs) == {"path", "ts"}
    assert d.confirmed == 3


def test_finds_hmac_with_field_key():
    keys = ["k1secret", "k1secret", "k1secret"]
    nonce = ["n1", "n2", "n3"]
    target = [
        hmac.new(k.encode(), ("X" + n).encode(), hashlib.sha256).hexdigest()
        for k, n in zip(keys, nonce, strict=True)
    ]
    atoms = {"nonce": nonce, "const": ["X", "X", "X"]}
    d, _ = search_derivation(target, atoms, key_candidates=[("tok", keys)])
    assert d is not None and d.scheme == "hmac" and d.key_label == "tok"


def test_truncated_digest():
    vals = ["a", "b", "c", "d"]
    target = [hashlib.md5(v.encode()).hexdigest()[:8] for v in vals]
    d, _ = search_derivation(target, {"v": vals})
    assert d is not None and d.trunc == 8 and d.algo == "md5"


def test_crc32():
    vals = ["10", "20", "30"]
    import zlib

    target = [f"{zlib.crc32(v.encode()) & 0xFFFFFFFF:08x}" for v in vals]
    d, _ = search_derivation(target, {"v": vals})
    assert d is not None and d.scheme == "crc32"


def test_no_construction_for_random():
    import secrets

    target = [secrets.token_hex(16) for _ in range(6)]
    atoms = {"a": ["1", "2", "3", "4", "5", "6"], "b": ["x"] * 6}
    d, tried = search_derivation(target, atoms)
    assert d is None
    assert tried > 0


def test_apply_derivation_roundtrip():
    vals = ["a", "b", "c"]
    target = [hashlib.sha1(v.encode()).hexdigest() for v in vals]
    d, _ = search_derivation(target, {"v": vals})
    assert d is not None
    assert apply_derivation(d, {"v": vals}, 1) == target[1]


def test_empty_target():
    d, tried = search_derivation([], {})
    assert d is None and tried == 0


def test_budget_is_respected():
    target = ["deadbeef" * 4] * 3
    atoms = {f"a{i}": ["x", "y", "z"] for i in range(12)}
    _d, tried = search_derivation(target, atoms, max_ops=50)
    assert tried <= 200  # a small budget stops quickly
