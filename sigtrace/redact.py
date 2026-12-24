"""Redaction: hide secrets in captures and in HAR files.

Two jobs:

* :func:`redact_value` shortens a single value for display (reports redact by
  default; raw values only with an explicit flag).
* :func:`redact_har` rewrites a whole HAR, replacing cookie values,
  ``Authorization`` headers, tokens and other secrets so it can be shared.
"""

from __future__ import annotations

import json
import re

# Header names whose *value* is always a secret.
SECRET_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "api-key",
    "x-amz-security-token",
}

# Query/cookie/body field names that usually hold a secret.
SECRET_NAMES = re.compile(
    r"(?i)\b(token|secret|password|passwd|pwd|api[_-]?key|auth|session|sid|"
    r"access[_-]?token|refresh[_-]?token|bearer|credential)\b"
)

_JWT_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_LONG_SECRET_RE = re.compile(r"^[A-Za-z0-9+/=_-]{32,}$")

REDACTED = "<redacted>"


def looks_secret(name: str, value: str) -> bool:
    """Heuristic: does this ``name=value`` pair look like a secret?"""
    if name.lower() in SECRET_HEADERS:
        return True
    if SECRET_NAMES.search(name):
        return True
    if _JWT_RE.match(value):
        return True
    return bool(len(value) >= 32 and _LONG_SECRET_RE.match(value))


def redact_value(value: str, keep: int = 4) -> str:
    """Mask the middle of a value, keeping a short prefix for recognisability."""
    if len(value) <= keep:
        return "*" * len(value)
    return f"{value[:keep]}...<redacted {len(value)} chars>"


def _redact_pairs(items: list) -> int:
    count = 0
    for it in items:
        if isinstance(it, dict) and "name" in it:
            name = str(it.get("name", ""))
            value = str(it.get("value", ""))
            if looks_secret(name, value):
                it["value"] = REDACTED
                count += 1
    return count


def redact_har(data: dict) -> int:
    """Redact secrets in a parsed HAR document in place. Returns how many
    values were redacted."""
    count = 0
    log = data.get("log")
    if not isinstance(log, dict):
        return 0
    for entry in log.get("entries", []):
        if not isinstance(entry, dict):
            continue
        for which in ("request", "response"):
            msg = entry.get(which)
            if not isinstance(msg, dict):
                continue
            for key in ("headers", "cookies", "queryString"):
                if isinstance(msg.get(key), list):
                    count += _redact_pairs(msg[key])
            post = msg.get("postData")
            if isinstance(post, dict) and isinstance(post.get("params"), list):
                count += _redact_pairs(post["params"])
            # Redact obvious tokens inside raw bodies too.
            if isinstance(post, dict) and isinstance(post.get("text"), str):
                new_text, hits = _redact_body(post["text"])
                post["text"] = new_text
                count += hits
    return count


def _redact_body(text: str) -> tuple[str, int]:
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            obj = json.loads(stripped)
        except ValueError:
            return text, 0
        hits = _redact_json(obj)
        if hits:
            return json.dumps(obj), hits
        return text, 0
    return text, 0


def _redact_json(obj: object) -> int:
    count = 0
    if isinstance(obj, dict):
        for k, v in list(obj.items()):
            if isinstance(v, str) and looks_secret(str(k), v):
                obj[k] = REDACTED
                count += 1
            else:
                count += _redact_json(v)
    elif isinstance(obj, list):
        for item in obj:
            count += _redact_json(item)
    return count
