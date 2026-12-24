"""Detect and peel encoding layers off a single string value.

Each ``try_*`` function decodes exactly one layer and returns a :class:`Decoded`
or ``None``. :func:`peel` applies them repeatedly to build a small tree, so a
value like ``base64("random-constant-timestamp")`` shows its inner structure.
Detection is conservative: a layer is only reported when decoding plainly
succeeds and yields something more structured than the input, so random
strings are not mislabelled as base64.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import json
import math
import re
import string
from urllib.parse import unquote

from .model import Decoded

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_PRINTABLE = set(string.printable)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for c in text if c in _PRINTABLE)
    return good / len(text)


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def describe_alphabet(text: str) -> str:
    """Name the character set used, e.g. 'lowercase hex' or 'base64url'."""
    if not text:
        return "empty"
    chars = set(text)
    if chars <= set("0123456789"):
        return "digits"
    if chars <= set("0123456789abcdef"):
        return "lowercase hex"
    if chars <= set("0123456789ABCDEF"):
        return "uppercase hex"
    if chars <= set(string.hexdigits):
        return "hex"
    if chars <= set(string.ascii_letters + string.digits + "+/="):
        return "base64"
    if chars <= set(string.ascii_letters + string.digits + "-_="):
        return "base64url"
    if chars <= set(string.ascii_lowercase + string.digits):
        return "lowercase alphanumeric"
    if chars <= set(string.ascii_letters + string.digits):
        return "alphanumeric"
    return "mixed"


def try_url(value: str) -> Decoded | None:
    if "%" not in value:
        return None
    decoded = unquote(value)
    if decoded == value:
        return None
    return Decoded(codec="url", detail="percent-encoding", inner=decoded)


def try_hex(value: str) -> Decoded | None:
    if len(value) < 8 or len(value) % 2 != 0 or not _HEX_RE.match(value):
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _printable_ratio(text) < 0.9:
        return None
    return Decoded(codec="hex", detail=f"{len(raw)} bytes", inner=text)


def _b64_decode(value: str, urlsafe: bool) -> bytes | None:
    pad = (-len(value)) % 4
    padded = value + ("=" * pad)
    try:
        if urlsafe:
            return base64.urlsafe_b64decode(padded)
        return base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None


def try_base64(value: str) -> Decoded | None:
    stripped = value.rstrip("=")
    if len(stripped) < 8:
        return None
    urlsafe = False
    if _B64_RE.match(value):
        urlsafe = False
    elif _B64URL_RE.match(value):
        urlsafe = True
    else:
        return None
    raw = _b64_decode(value, urlsafe)
    if raw is None:
        return None
    if raw[:2] == b"\x1f\x8b":  # let gzip layer handle it next
        text = raw.decode("latin-1")
        return Decoded(codec="base64url" if urlsafe else "base64", detail="binary", inner=text)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _printable_ratio(text) < 0.9:
        return None
    # Guard against trivially reversible junk: inner should differ meaningfully.
    if text == value:
        return None
    return Decoded(
        codec="base64url" if urlsafe else "base64",
        detail=f"{len(raw)} bytes",
        inner=text,
    )


def try_gzip(value: str) -> Decoded | None:
    raw = value.encode("latin-1", errors="ignore")
    if raw[:2] != b"\x1f\x8b":
        return None
    try:
        text = gzip.decompress(raw).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    return Decoded(codec="gzip", detail=f"{len(raw)} bytes compressed", inner=text)


def try_jwt(value: str) -> Decoded | None:
    parts = value.split(".")
    if len(parts) not in (2, 3):
        return None
    head = _b64_decode(parts[0], urlsafe=True)
    if head is None:
        return None
    try:
        header = json.loads(head)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header:
        return None
    payload_raw = _b64_decode(parts[1], urlsafe=True)
    claims = ""
    if payload_raw is not None:
        try:
            claims = json.dumps(json.loads(payload_raw), sort_keys=True)
        except (ValueError, UnicodeDecodeError):
            claims = payload_raw.decode("utf-8", errors="replace")
    alg = header.get("alg")
    return Decoded(
        codec="jwt",
        detail=f"alg={alg} (signature not verified)",
        inner=claims,
        children=[Decoded(codec="json", detail="JWT header", inner=json.dumps(header, sort_keys=True))],
    )


def try_json(value: str) -> Decoded | None:
    stripped = value.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        obj = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(obj, (dict, list)):
        return None
    return Decoded(codec="json", detail="JSON structure", inner=json.dumps(obj, sort_keys=True))


# JWT must be tried before base64 (its parts are base64url); gzip before base64
# has already produced latin-1 bytes we re-feed.
_CODECS = (try_jwt, try_url, try_gzip, try_base64, try_hex, try_json)


def peel(value: str, *, max_depth: int = 6) -> Decoded | None:
    """Peel encoding layers off ``value`` into a tree. Returns the outermost
    :class:`Decoded`, or ``None`` if nothing decodes."""
    if not value or max_depth <= 0:
        return None
    for fn in _CODECS:
        layer = fn(value)
        if layer is None:
            continue
        if layer.codec != "jwt":  # jwt already attaches its header child
            child = peel(layer.inner, max_depth=max_depth - 1)
            if child is not None:
                layer.children.append(child)
        return layer
    return None


def split_delimited(values: list[str]) -> tuple[str, int] | None:
    """If every value splits into the same number of parts on one separator,
    return ``(separator, n_parts)``. Used to decompose joined tuples."""
    if len(values) < 2:
        return None
    best: tuple[str, int] | None = None
    for sep in ("|", ":", ";", ",", "~", "--", "-", "."):
        counts = {v.count(sep) for v in values if v}
        if len(counts) == 1:
            n = counts.pop()
            # require the separator actually appears and splits uniformly
            if (
                n >= 1
                and (best is None or n > best[1])
                and all(len(v.split(sep)) == n + 1 for v in values if v)
            ):
                best = (sep, n + 1)
    return best
