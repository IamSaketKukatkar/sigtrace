"""A loopback-only practice lab of request-signing schemes.

The lab is the project's own target: every demonstration runs against it, so
nothing here touches a third-party service. It offers tiers of rising
difficulty, each with a single source-of-truth ``sign`` function that both the
server (to verify) and the capture driver (to produce valid requests) use.

Tiers:

* ``t1-b64``   base64 of ``random | constant | timestamp`` (field order and
  separator come from the config). This is the classic case.
* ``t2-xor``   ``hex(message XOR fixed-key)`` over ``method|path|timestamp``.
* ``t3-hmac``  ``hex(HMAC-SHA256(key=session-token, method|path|timestamp))``;
  the token is issued by ``/session`` and echoed in a request header.
* ``t4-nonce`` like t3 but keyed material also mixes a per-request nonce issued
  by ``/nonce`` (a chained scheme).
* ``t5-vm``    a tiny bytecode VM computes the signature (see :mod:`sigtrace.vm`).
* ``control``  the changing field is truly random: no construction exists.

The server binds to 127.0.0.1 only and never makes outbound requests.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import random
import secrets
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import vm

TIERS = ("t1-b64", "t2-xor", "t3-hmac", "t4-nonce", "t5-vm", "control")
SIG_HEADER = "x-sig"
TOKEN_HEADER = "x-token"  # noqa: S105 - a header name, not a secret
NONCE_HEADER = "x-nonce"
TS_HEADER = "x-ts"
SKEW_WINDOW = 300  # seconds a timestamp may be off


# A fixed VM program for tier 5: sha256(path | ts | salt), hex, first 16 chars.
VM_PROGRAM = {
    "opcodes": {
        "PUSH": 1,
        "PUSH_INPUT": 2,
        "CONCAT": 3,
        "SHA256": 10,
        "HEX": 11,
        "SLICE": 12,
        "HALT": 99,
    },
    "code": [
        [2, "path"],
        [1, "|"],
        [3],
        [2, "ts"],
        [3],
        [1, "|"],
        [3],
        [1, "SALT"],
        [3],
        [10],
        [11],
        [12, 0, 16],
        [99],
    ],
}


@dataclass
class LabConfig:
    """Everything that varies between randomised lab configurations."""

    tier: str
    constant: str
    separator: str
    field_order: tuple[str, ...]
    xor_key: bytes
    hmac_key: str  # the issued session token
    salt: str
    seed: int

    @staticmethod
    def random_for(tier: str, seed: int) -> LabConfig:
        rng = random.Random(seed)  # noqa: S311 - lab fixtures, not crypto
        seps = ["-", ":", "|", ".", ""]
        orders = [
            ("random", "constant", "ts"),
            ("constant", "random", "ts"),
            ("ts", "random", "constant"),
            ("random", "ts", "constant"),
        ]
        return LabConfig(
            tier=tier,
            constant="".join(rng.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=8)),
            separator=rng.choice(seps),
            field_order=rng.choice(orders),
            xor_key=bytes(rng.randrange(256) for _ in range(rng.randint(3, 6))),
            hmac_key=secrets.token_hex(16) if seed < 0 else f"{rng.getrandbits(128):032x}",
            salt="".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=6)),
            seed=seed,
        )


@dataclass
class SignContext:
    method: str
    path: str
    ts: str  # milliseconds since epoch, as string
    random: str  # per-request random (t1)
    token: str  # session token (t3/t4)
    nonce: str  # per-request nonce (t4)


def _message(cfg: LabConfig, ctx: SignContext) -> str:
    return cfg.separator.join([ctx.method, ctx.path, ctx.ts])


def sign(cfg: LabConfig, ctx: SignContext) -> str:
    """The one true signer. The server verifies by recomputing this."""
    tier = cfg.tier
    if tier == "t1-b64":
        parts = {"random": ctx.random, "constant": cfg.constant, "ts": ctx.ts}
        joined = cfg.separator.join(parts[name] for name in cfg.field_order)
        return base64.b64encode(joined.encode()).decode()
    if tier == "t2-xor":
        msg = _message(cfg, ctx).encode()
        key = cfg.xor_key
        return bytes(c ^ key[i % len(key)] for i, c in enumerate(msg)).hex()
    if tier == "t3-hmac":
        msg = _message(cfg, ctx).encode()
        return hmac.new(ctx.token.encode(), msg, hashlib.sha256).hexdigest()
    if tier == "t4-nonce":
        msg = cfg.separator.join([ctx.method, ctx.path, ctx.nonce]).encode()
        return hmac.new(ctx.token.encode(), msg, hashlib.sha256).hexdigest()
    if tier == "t5-vm":
        prog = vm.load_program(VM_PROGRAM)
        result = vm.emulate(prog, {"path": ctx.path, "ts": ctx.ts})
        return result.decode() if isinstance(result, bytes) else str(result)
    if tier == "control":
        return secrets.token_hex(16)
    raise ValueError(f"unknown tier {tier!r}")


def verify(cfg: LabConfig, ctx: SignContext, got: str, *, now_ms: int) -> tuple[bool, str]:
    """Server-side check. Returns ``(ok, reason)``."""
    try:
        ts = int(ctx.ts)
    except ValueError:
        return False, "bad timestamp"
    if abs(now_ms - ts) > SKEW_WINDOW * 1000:
        return False, "stale timestamp"
    if cfg.tier == "control":
        # Only freshness and a non-empty signature are enforced.
        return (bool(got), "empty signature" if not got else "")
    expected = sign(cfg, ctx)
    if hmac.compare_digest(expected, got):
        return True, ""
    return False, "signature mismatch"


# --------------------------------------------------------------------------
# Capture driver: build HAR entries for N valid requests (no sockets needed).
# --------------------------------------------------------------------------


@dataclass
class _Session:
    token: str
    nonce_counter: int = field(default=0)


def _now_ms(base_ms: int, i: int, rng: random.Random) -> int:
    # Spread captures a few hundred ms to a few seconds apart, like real traffic.
    return base_ms + i * rng.randint(200, 3000)


def build_captures(
    cfg: LabConfig,
    n: int,
    *,
    base_ms: int | None = None,
    path: str = "/api/v1/search",
    method: str = "POST",
    seed: int | None = None,
    token: str | None = None,
) -> list[dict]:
    """Return ``n`` HAR entry dicts of valid, signed requests.

    This is what ``lab capture`` records. It issues a session token up front
    (as ``/session`` would) and, for the nonce tier, a fresh nonce per request.
    ``token`` overrides the session token (so several sessions can be built).
    """
    rng = random.Random(cfg.seed if seed is None else seed)  # noqa: S311 - lab fixtures
    if base_ms is None:
        base_ms = int(_dt.datetime(2026, 12, 24, 12, 0, 0, tzinfo=_dt.UTC).timestamp() * 1000)
    token = cfg.hmac_key if token is None else token
    entries = []
    for i in range(n):
        now = _now_ms(base_ms, i, rng)
        ctx = SignContext(
            method=method,
            path=path,
            ts=str(now),
            random=f"{rng.getrandbits(64):016x}",
            token=token,
            nonce=f"{rng.getrandbits(64):016x}",
        )
        sig = sign(cfg, ctx)
        headers = [
            {"name": ":method", "value": method},
            {"name": ":path", "value": path},
            {"name": ":authority", "value": "lab.local"},
            {"name": "content-type", "value": "application/json"},
            {"name": "user-agent", "value": "sigtrace-lab/0.1"},
            {"name": TS_HEADER, "value": ctx.ts},
            {"name": SIG_HEADER, "value": sig},
        ]
        if cfg.tier in ("t3-hmac", "t4-nonce"):
            headers.append({"name": TOKEN_HEADER, "value": token})
        if cfg.tier == "t4-nonce":
            headers.append({"name": NONCE_HEADER, "value": ctx.nonce})
        body = json.dumps({"q": "demo", "page": i + 1})
        started = _dt.datetime.fromtimestamp(now / 1000, tz=_dt.UTC)
        entries.append(
            {
                "startedDateTime": started.isoformat().replace("+00:00", "Z"),
                "request": {
                    "method": method,
                    "url": f"https://lab.local{path}",
                    "httpVersion": "h2",
                    "headers": headers,
                    "queryString": [],
                    "cookies": [],
                    "postData": {"mimeType": "application/json", "text": body},
                },
                "response": {"status": 200, "content": {"text": "{}"}},
            }
        )
    return entries


def make_har(cfg: LabConfig, n: int, **kw) -> dict:
    """Wrap :func:`build_captures` in a full HAR 1.2 document."""
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "sigtrace-lab", "version": "0.1"},
            "entries": build_captures(cfg, n, **kw),
        }
    }


# --------------------------------------------------------------------------
# HTTP server (loopback only).
# --------------------------------------------------------------------------


class _LabHandler(BaseHTTPRequestHandler):
    server_version = "sigtrace-lab/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:  # silence default logging
        pass

    def _send(self, code: int, obj: dict) -> None:
        payload = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        cfg: LabConfig = self.server.lab_config  # type: ignore[attr-defined]
        if self.path == "/session":
            self._send(200, {"token": cfg.hmac_key})
        elif self.path == "/nonce":
            self._send(200, {"nonce": secrets.token_hex(8)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        cfg: LabConfig = self.server.lab_config  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > 1 << 20:
            self._send(413, {"error": "too large"})
            return
        self.rfile.read(length)
        ctx = SignContext(
            method="POST",
            path=self.path,
            ts=self.headers.get(TS_HEADER, ""),
            random="",
            token=self.headers.get(TOKEN_HEADER, cfg.hmac_key),
            nonce=self.headers.get(NONCE_HEADER, ""),
        )
        now_ms = int(_dt.datetime.now(tz=_dt.UTC).timestamp() * 1000)
        ok, reason = verify(cfg, ctx, self.headers.get(SIG_HEADER, ""), now_ms=now_ms)
        if ok:
            self._send(200, {"ok": True})
        else:
            self._send(401, {"ok": False, "reason": reason})


def make_server(cfg: LabConfig, port: int = 0) -> ThreadingHTTPServer:
    """Create a loopback-only lab server. ``port=0`` picks a free port."""
    server = ThreadingHTTPServer(("127.0.0.1", port), _LabHandler)
    server.lab_config = cfg  # type: ignore[attr-defined]
    return server
