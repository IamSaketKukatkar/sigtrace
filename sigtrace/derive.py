"""Search a bounded, documented space of constructions for a "derived" field.

A *derived* field is one whose value is computed from other request fields and
some constants. We try digests (MD5/SHA-1/SHA-256/SHA-512), HMAC variants,
CRC32, and XOR-with-a-repeating-key (solved by known-plaintext), over ordered
concatenations of the available atoms with a small set of separators, in a few
output encodings and truncations.

The search is **deterministic** (recipes are enumerated in a fixed order) and
**bounded** (it stops after ``max_ops`` recipe evaluations). A construction is
reported only when it reproduces the target on *every* capture; otherwise we
honestly say nothing was found. Keys for HMAC/XOR come only from values present
in the captures or a user-supplied wordlist -- never guessed by brute force.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import zlib

from .model import Derivation

_HASHES = ("md5", "sha1", "sha256", "sha512")
_SEPARATORS = ("", "-", ":", "|", ".", "/")
_TRUNCATIONS = (None, 8, 16, 32)
DEFAULT_MAX_OPS = 400_000
MAX_SEQ_LEN = 3
MAX_ATOMS = 12


def _encodings(raw: bytes) -> dict[str, str]:
    """All output encodings we recognise for a digest's raw bytes."""
    b64 = base64.b64encode(raw).decode()
    b64url = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return {
        "hex": raw.hex(),
        "HEX": raw.hex().upper(),
        "base64": b64,
        "base64url": b64url,
    }


def _atom_names(atoms: dict[str, list[str]]) -> list[str]:
    # Deterministic order: sorted by name, capped.
    return sorted(atoms)[:MAX_ATOMS]


def _sequences(names: list[str]):
    """Ordered atom sequences of length 1..MAX_SEQ_LEN, deterministic order."""
    for length in range(1, MAX_SEQ_LEN + 1):
        yield from itertools.permutations(names, length)


class _Budget:
    def __init__(self, max_ops: int) -> None:
        self.max_ops = max_ops
        self.ops = 0

    def spend(self, n: int = 1) -> bool:
        self.ops += n
        return self.ops <= self.max_ops


def _joined(seq: tuple[str, ...], sep: str, atoms: dict[str, list[str]], idx: int) -> str | None:
    parts = []
    for name in seq:
        vals = atoms.get(name)
        if not vals or idx >= len(vals) or vals[idx] == "":
            return None
        parts.append(vals[idx])
    return sep.join(parts)


def _try_digest_recipe(
    target: list[str],
    seq: tuple[str, ...],
    sep: str,
    algo: str,
    atoms: dict[str, list[str]],
    key: tuple[str, list[str]] | None,
    budget: _Budget,
) -> Derivation | None:
    """Test every encoding/truncation of one hash recipe against all captures.

    ``key`` is ``(label, per_capture_key_values)``: ``None`` for a plain digest,
    otherwise HMAC keyed per capture (so a key that is itself a request field or
    a nonce from an earlier response works)."""
    n = len(target)
    if not budget.spend():
        return None

    def digest(idx: int) -> bytes | None:
        msg = _joined(seq, sep, atoms, idx)
        if msg is None:
            return None
        data = msg.encode("utf-8")
        if key is None:
            return hashlib.new(algo, data).digest()
        import hmac

        keyvals = key[1]
        if idx >= len(keyvals) or keyvals[idx] == "":
            return None
        return hmac.new(keyvals[idx].encode("utf-8"), data, algo).digest()

    # Hash only capture 0 first; most recipes fail here, so skip the rest.
    raw0 = digest(0)
    if raw0 is None:
        return None
    enc0 = _encodings(raw0)
    for enc_name, enc_val in enc0.items():
        for trunc in _TRUNCATIONS:
            cand0 = enc_val[:trunc] if trunc else enc_val
            if cand0 != target[0] or not cand0:
                continue
            ok = True
            for idx in range(1, n):
                raw = digest(idx)
                if raw is None:
                    ok = False
                    break
                encv = _encodings(raw)[enc_name]
                cand = encv[:trunc] if trunc else encv
                if cand != target[idx]:
                    ok = False
                    break
            if ok:
                label = f"{algo}" if key is None else f"hmac-{algo}[key={key[0]}]"
                enc_label = enc_name if trunc is None else f"{enc_name}[:{trunc}]"
                recipe = f"{enc_label}({label}({_recipe_msg(seq, sep)}))"
                return Derivation(
                    recipe=recipe,
                    confirmed=n,
                    total=n,
                    inputs=list(seq),
                    key_source=key[0] if key else "",
                    scheme="digest" if key is None else "hmac",
                    algo=algo,
                    encoding=enc_name,
                    trunc=trunc,
                    separator=sep,
                    key_label=key[0] if key else "",
                )
    return None


def _recipe_msg(seq: tuple[str, ...], sep: str) -> str:
    sep_label = {"": "+"}.get(sep, f" {sep!r} ")
    return sep_label.join(seq)


def _try_crc32(
    target: list[str],
    seq: tuple[str, ...],
    sep: str,
    atoms: dict[str, list[str]],
    budget: _Budget,
) -> Derivation | None:
    n = len(target)
    if not budget.spend():
        return None
    for form_name in ("hex8", "decimal"):
        ok = True
        for idx in range(n):
            msg = _joined(seq, sep, atoms, idx)
            if msg is None:
                return None
            c = zlib.crc32(msg.encode("utf-8")) & 0xFFFFFFFF
            cand = f"{c:08x}" if form_name == "hex8" else str(c)
            if cand != target[idx]:
                ok = False
                break
        if ok:
            return Derivation(
                recipe=f"crc32:{form_name}({_recipe_msg(seq, sep)})",
                confirmed=n,
                total=n,
                inputs=list(seq),
                scheme="crc32",
                encoding=form_name,
                separator=sep,
            )
    return None


def _try_xor_hex(
    target: list[str],
    seq: tuple[str, ...],
    sep: str,
    atoms: dict[str, list[str]],
    budget: _Budget,
) -> Derivation | None:
    """Known-plaintext XOR: if target is hex(plaintext XOR repeating-key), the
    key stream is the same on every capture. Recover it and check periodicity."""
    n = len(target)
    if not budget.spend():
        return None
    # target must be hex of equal length to the plaintext guess
    keystream: bytes | None = None
    period: int | None = None
    for idx in range(n):
        msg = _joined(seq, sep, atoms, idx)
        if msg is None:
            return None
        t = target[idx]
        if len(t) % 2 != 0:
            return None
        try:
            cipher = bytes.fromhex(t)
        except ValueError:
            return None
        plain = msg.encode("utf-8")
        if len(cipher) != len(plain) or not cipher:
            return None
        ks = bytes(c ^ p for c, p in zip(cipher, plain, strict=True))
        # smallest period dividing len
        p = _smallest_period(ks)
        if idx == 0:
            keystream = ks[:p]
            period = p
        else:
            # key must repeat to this capture's length and match our key
            if keystream is None or period is None:
                return None
            extended = (keystream * (len(ks) // period + 1))[: len(ks)]
            if extended != ks:
                return None
    if keystream is None:
        return None
    return Derivation(
        recipe=f"hex(xor({_recipe_msg(seq, sep)}, key=0x{keystream.hex()}))",
        confirmed=n,
        total=n,
        inputs=list(seq),
        key_source="recovered by known-plaintext",
        scheme="xor",
        encoding="hex",
        separator=sep,
        xor_key_hex=keystream.hex(),
    )


def apply_derivation(d: Derivation, atoms: dict[str, list[str]], idx: int) -> str | None:
    """Recompute a derived value for capture ``idx`` using recipe ``d``.

    Used to confirm a recovered construction on a held-out capture and by the
    bench harness. Returns the predicted value, or ``None`` if an input is
    missing."""
    try:
        parts = [atoms[a][idx] for a in d.inputs]
    except (KeyError, IndexError):
        return None
    if any(p == "" for p in parts):
        return None
    msg = d.separator.join(parts).encode("utf-8")
    if d.scheme == "crc32":
        c = zlib.crc32(msg) & 0xFFFFFFFF
        return f"{c:08x}" if d.encoding == "hex8" else str(c)
    if d.scheme == "xor":
        key = bytes.fromhex(d.xor_key_hex)
        return bytes(ch ^ key[i % len(key)] for i, ch in enumerate(msg)).hex()
    if d.scheme in ("digest", "hmac"):
        if d.scheme == "hmac":
            import hmac

            keyvals = atoms.get(d.key_label)
            if not keyvals or idx >= len(keyvals) or keyvals[idx] == "":
                return None
            raw = hmac.new(keyvals[idx].encode("utf-8"), msg, d.algo).digest()
        else:
            raw = hashlib.new(d.algo, msg).digest()
        enc = _encodings(raw)[d.encoding]
        return enc[: d.trunc] if d.trunc else enc
    return None


def _smallest_period(data: bytes) -> int:
    n = len(data)
    for p in range(1, n + 1):
        if n % p != 0:
            continue
        if data == (data[:p] * (n // p)):
            return p
    return n


def search_derivation(
    target: list[str],
    atoms: dict[str, list[str]],
    *,
    key_candidates: list[tuple[str, list[str]]] | None = None,
    max_ops: int = DEFAULT_MAX_OPS,
) -> tuple[Derivation | None, int]:
    """Try to reproduce ``target`` from ``atoms``.

    ``atoms`` maps each available input name to its per-capture values (same
    length as ``target``). ``key_candidates`` is a list of
    ``(label, per_capture_key_values)`` HMAC keys drawn from captured values or
    a wordlist. Returns ``(derivation_or_None, recipes_tried)``.
    """
    n = len(target)
    if n == 0 or any(v == "" for v in target):
        return None, 0
    names = _atom_names(atoms)
    budget = _Budget(max_ops)
    keys = key_candidates or []

    # A changing target can only come from a message that includes at least one
    # changing atom (a message of only constants is constant). Pruning these
    # sequences makes the search far smaller and faster, and is exact.
    changing = {name for name in names if len({*atoms[name]}) > 1}

    for seq in _sequences(names):
        if not any(name in changing for name in seq):
            continue
        for sep in _SEPARATORS:
            # plain digests
            for algo in _HASHES:
                found = _try_digest_recipe(target, seq, sep, algo, atoms, None, budget)
                if found:
                    return found, budget.ops
            # crc32
            found = _try_crc32(target, seq, sep, atoms, budget)
            if found:
                return found, budget.ops
            # xor known-plaintext
            found = _try_xor_hex(target, seq, sep, atoms, budget)
            if found:
                return found, budget.ops
            # hmac with each key candidate (likely keys first)
            for key in keys:
                for algo in ("md5", "sha1", "sha256"):
                    found = _try_digest_recipe(target, seq, sep, algo, atoms, key, budget)
                    if found:
                        return found, budget.ops
            if budget.ops > max_ops:
                return None, budget.ops
    return None, budget.ops
