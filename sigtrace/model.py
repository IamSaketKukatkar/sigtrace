"""Data model: captures, fields, and analysis results.

A *capture* is one recorded request (plus the little we need from its
response). A *field* is one named value inside a request: a header, a query
parameter, a cookie, or a leaf of the JSON/form body. Classification and
derivation produce :class:`FieldResult` objects.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from enum import StrEnum


class Location(StrEnum):
    """Where a field lives inside a request."""

    HEADER = "header"
    QUERY = "query"
    COOKIE = "cookie"
    BODY = "body"


class FieldKind(StrEnum):
    """How a field behaves across the captures."""

    CONSTANT = "constant"
    PER_SESSION = "per-session"
    TIMESTAMP = "timestamp"
    COUNTER = "counter"
    RANDOM = "random"
    DERIVED = "derived"
    UNKNOWN = "unknown"


@dataclass
class Capture:
    """One recorded request to an endpoint.

    ``headers``, ``query`` and ``cookies`` keep duplicate names: each is a list
    of ``(name, value)`` pairs in wire order. ``body`` is the decoded request
    body text (empty string if none). ``started_at`` is the capture time, used
    to measure timestamp skew.
    """

    method: str
    url: str
    scheme: str
    host: str
    path: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    query: list[tuple[str, str]] = field(default_factory=list)
    cookies: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    body_mime: str = ""
    started_at: _dt.datetime | None = None
    source: str = ""  # file name / index, for error messages

    def endpoint_key(self) -> tuple[str, str, str]:
        """Group key: same method, host and path count as the same endpoint."""
        return (self.method.upper(), self.host.lower(), self.path)


@dataclass
class Observation:
    """One field's values across every capture, in capture order."""

    location: Location
    name: str
    values: list[str]  # one per capture; "" means absent in that capture
    present: list[bool]  # whether the field existed in each capture


@dataclass
class Decoded:
    """A peeled layer of an encoded value (e.g. base64 -> inner bytes)."""

    codec: str  # "base64", "hex", "jwt", "gzip", "url", "json", ...
    detail: str  # human note, e.g. alphabet or JWT alg
    inner: str  # the decoded text, ready to re-analyse
    children: list[Decoded] = field(default_factory=list)


@dataclass
class Derivation:
    """A construction that reproduces a derived field on every capture.

    The structured fields (``scheme`` etc.) let :mod:`sigtrace.codegen` emit
    working replay code without parsing the human ``recipe`` string.
    """

    recipe: str  # human-readable, e.g. "hex(md5(path + ts))"
    confirmed: int  # how many captures it reproduced
    total: int  # how many captures were testable
    inputs: list[str] = field(default_factory=list)  # field names used, in order
    key_source: str = ""  # where an HMAC/XOR key came from, if any
    # Machine-usable spec:
    scheme: str = ""  # "digest" | "hmac" | "crc32" | "xor"
    algo: str = ""  # md5/sha1/sha256/sha512 (digest, hmac)
    encoding: str = ""  # hex/HEX/base64/base64url/decimal/hex8
    trunc: int | None = None
    separator: str = ""
    key_label: str = ""  # atom name or wordlist label of HMAC key
    xor_key_hex: str = ""  # recovered XOR key


@dataclass
class FieldResult:
    """The verdict for one field."""

    location: Location
    name: str
    kind: FieldKind
    detail: str = ""  # entropy, skew, alphabet, etc.
    sample: str = ""  # one example value (redacted unless --raw)
    decoded: Decoded | None = None
    derivation: Derivation | None = None
    redacted: bool = False


@dataclass
class Analysis:
    """The full result for one endpoint."""

    method: str
    host: str
    path: str
    n_captures: int
    fields: list[FieldResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
