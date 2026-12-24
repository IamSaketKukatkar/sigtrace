"""Read captures from HAR 1.2 files and mitmproxy-style JSON.

The parser is deliberately forgiving: a single malformed entry is skipped with
a note rather than killing the whole run, bodies may be base64 or binary,
header names may repeat, and HTTP/2 pseudo-headers (``:method`` etc.) are
understood. Files are size-capped so a hostile or accidental multi-gigabyte
HAR cannot exhaust memory.
"""

from __future__ import annotations

import base64
import binascii
import datetime as _dt
import json
import os
from urllib.parse import parse_qsl, urlsplit

from .model import Capture

DEFAULT_MAX_BYTES = 512 * 1024 * 1024  # 512 MiB hard cap on a single file


class HarError(Exception):
    """Raised for an input we cannot read at all (not for a skippable entry)."""


def _read_text(path: str, max_bytes: int) -> str:
    if os.path.isdir(path):
        raise HarError(f"{path}: is a directory, not a file")
    try:
        size = os.path.getsize(path)
    except OSError as exc:  # pragma: no cover - rare
        raise HarError(f"{path}: {exc.strerror or exc}") from exc
    if size > max_bytes:
        raise HarError(
            f"{path}: file is {size} bytes, over the {max_bytes}-byte cap "
            f"(raise it with --max-bytes if you trust this file)"
        )
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            return fh.read(max_bytes + 1)
    except OSError as exc:
        raise HarError(f"{path}: {exc.strerror or exc}") from exc


def _parse_dt(text: str | None) -> _dt.datetime | None:
    if not text:
        return None
    raw = text.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.UTC)
    return dt


def _decode_body(post: dict) -> tuple[str, str]:
    """Return ``(text, mime)`` for a HAR ``postData`` object."""
    if not isinstance(post, dict):
        return "", ""
    mime = str(post.get("mimeType", "") or "")
    if isinstance(post.get("params"), list) and not post.get("text"):
        # Form fields given structurally rather than as a raw body.
        pairs = []
        for p in post["params"]:
            if isinstance(p, dict):
                pairs.append(f"{p.get('name', '')}={p.get('value', '')}")
        return "&".join(pairs), mime or "application/x-www-form-urlencoded"
    text = post.get("text", "")
    if not isinstance(text, str):
        return "", mime
    if post.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text, validate=False)
        except (binascii.Error, ValueError):
            return text, mime
        try:
            return raw.decode("utf-8"), mime
        except UnicodeDecodeError:
            # Binary body: keep it reachable but clearly tagged.
            return raw.decode("latin-1"), mime or "application/octet-stream"
    return text, mime


def _pairs(items: object) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict) and "name" in it:
                out.append((str(it["name"]), str(it.get("value", ""))))
    return out


def _capture_from_har_entry(entry: dict, source: str) -> Capture:
    req = entry.get("request")
    if not isinstance(req, dict):
        raise ValueError("entry has no request object")
    method = str(req.get("method", "") or "GET")
    url = str(req.get("url", "") or "")

    raw_headers = _pairs(req.get("headers"))
    headers: list[tuple[str, str]] = []
    pseudo: dict[str, str] = {}
    for name, value in raw_headers:
        if name.startswith(":"):
            pseudo[name.lower()] = value
        else:
            headers.append((name, value))

    split = urlsplit(url) if url else urlsplit("")
    scheme = split.scheme or pseudo.get(":scheme", "")
    host = split.hostname or pseudo.get(":authority", "")
    # Strip a possible host header if url had none.
    if not host:
        for name, value in headers:
            if name.lower() == "host":
                host = value.split(":")[0]
                break
    path = split.path or pseudo.get(":path", "") or "/"
    if ":path" in pseudo and "?" in pseudo[":path"] and not split.query:
        path = pseudo[":path"].split("?", 1)[0]
    if pseudo.get(":method") and not req.get("method"):
        method = pseudo[":method"]

    query = _pairs(req.get("queryString"))
    if not query and split.query:
        query = list(parse_qsl(split.query, keep_blank_values=True))
    if not query and ":path" in pseudo and "?" in pseudo[":path"]:
        query = list(parse_qsl(pseudo[":path"].split("?", 1)[1], keep_blank_values=True))

    cookies = _pairs(req.get("cookies"))
    body, mime = _decode_body(req.get("postData", {}))

    return Capture(
        method=method,
        url=url,
        scheme=scheme,
        host=host,
        path=path,
        headers=headers,
        query=query,
        cookies=cookies,
        body=body,
        body_mime=mime,
        started_at=_parse_dt(entry.get("startedDateTime")),
        source=source,
    )


def _capture_from_mitm(obj: dict, source: str) -> Capture:
    """One request in a loose mitmproxy-style JSON object.

    Accepts ``method``/``url``/``headers``/``content`` (or ``body``) and an
    optional ``timestamp_start``/``timestamp``. Headers may be a dict or a list
    of pairs.
    """
    req = obj.get("request", obj)
    method = str(req.get("method", "GET") or "GET")
    url = str(req.get("url", "") or "")
    if not url and "path" in req:
        host = str(req.get("host", "") or req.get("authority", ""))
        scheme = str(req.get("scheme", "https"))
        url = f"{scheme}://{host}{req.get('path', '')}" if host else str(req.get("path"))

    hdrs = req.get("headers")
    headers: list[tuple[str, str]] = []
    if isinstance(hdrs, dict):
        headers = [(str(k), str(v)) for k, v in hdrs.items()]
    elif isinstance(hdrs, list):
        for it in hdrs:
            if isinstance(it, (list, tuple)) and len(it) == 2:
                headers.append((str(it[0]), str(it[1])))
            elif isinstance(it, dict) and "name" in it:
                headers.append((str(it["name"]), str(it.get("value", ""))))

    body = req.get("content", req.get("body", ""))
    if isinstance(body, (bytes, bytearray)):
        body = bytes(body).decode("latin-1")
    body = str(body or "")

    ts = req.get("timestamp_start") or obj.get("timestamp_start") or req.get("timestamp")
    started = None
    if isinstance(ts, (int, float)):
        started = _dt.datetime.fromtimestamp(ts, tz=_dt.UTC)
    elif isinstance(ts, str):
        started = _parse_dt(ts)

    split = urlsplit(url)
    host = split.hostname or str(req.get("host", "") or "")
    pseudo_headers = [(n, v) for n, v in headers if not n.startswith(":")]
    return Capture(
        method=method,
        url=url,
        scheme=split.scheme or "https",
        host=host,
        path=split.path or "/",
        headers=pseudo_headers,
        query=list(parse_qsl(split.query, keep_blank_values=True)),
        cookies=[],
        body=body,
        body_mime="",
        started_at=started,
        source=source,
    )


def load_captures(path: str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> tuple[list[Capture], list[str]]:
    """Load every request from one file.

    Returns ``(captures, warnings)``. Raises :class:`HarError` only when the
    file cannot be read or parsed as JSON at all; individual bad entries become
    warnings.
    """
    text = _read_text(path, max_bytes)
    if len(text) > max_bytes:
        raise HarError(f"{path}: file exceeds the {max_bytes}-byte cap")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise HarError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from exc

    warnings: list[str] = []
    captures: list[Capture] = []
    base = os.path.basename(path)

    if isinstance(data, dict) and isinstance(data.get("log"), dict):
        entries = data["log"].get("entries")
        if not isinstance(entries, list):
            raise HarError(f"{path}: HAR log has no entries array")
        for i, entry in enumerate(entries):
            if not isinstance(entry, dict):
                warnings.append(f"{base}: entry {i} is not an object, skipped")
                continue
            try:
                captures.append(_capture_from_har_entry(entry, f"{base}#{i}"))
            except (ValueError, KeyError, TypeError) as exc:
                warnings.append(f"{base}: entry {i} skipped ({exc})")
        return captures, warnings

    # mitmproxy-style: a list of flows, or {"requests": [...]} / {"flows": [...]}
    flows: list = []
    if isinstance(data, list):
        flows = data
    elif isinstance(data, dict):
        for key in ("flows", "requests", "entries"):
            if isinstance(data.get(key), list):
                flows = data[key]
                break
        else:
            flows = [data]  # a single request object
    for i, obj in enumerate(flows):
        if not isinstance(obj, dict):
            warnings.append(f"{base}: item {i} is not an object, skipped")
            continue
        try:
            captures.append(_capture_from_mitm(obj, f"{base}#{i}"))
        except (ValueError, KeyError, TypeError) as exc:
            warnings.append(f"{base}: item {i} skipped ({exc})")
    if not captures and not warnings:
        raise HarError(f"{path}: no requests found (not a HAR or mitmproxy JSON?)")
    return captures, warnings
