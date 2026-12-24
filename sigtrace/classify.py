"""Turn a group of captures into a per-field classification.

The flow: build one :class:`Observation` per field (header, query parameter,
cookie, body leaf), classify each as constant / per-session / timestamp /
counter / random / unknown, then try to *derive* every field that still looks
random, using the other fields as inputs. Finally peel encoding layers and,
when a value decomposes into a fixed tuple, classify each component.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from urllib.parse import parse_qsl

from .derive import search_derivation
from .encoding import describe_alphabet, peel, shannon_entropy, split_delimited
from .model import (
    Analysis,
    Capture,
    FieldKind,
    FieldResult,
    Location,
    Observation,
)
from .redact import looks_secret, redact_value

_INT_RE = re.compile(r"^-?\d+$")


def group_by_endpoint(captures: list[Capture]) -> dict[tuple[str, str, str], list[Capture]]:
    groups: dict[tuple[str, str, str], list[Capture]] = {}
    for cap in captures:
        groups.setdefault(cap.endpoint_key(), []).append(cap)
    return groups


def _flatten_body(cap: Capture) -> dict[str, str]:
    body = cap.body.strip()
    if not body:
        return {}
    mime = cap.body_mime.lower()
    if "json" in mime or body[:1] in "{[":
        try:
            obj = json.loads(body)
        except ValueError:
            return {}
        out: dict[str, str] = {}
        _flatten_json(obj, "", out)
        return out
    if "x-www-form-urlencoded" in mime or ("=" in body and "\n" not in body and "&" in body):
        return {f"form:{k}": v for k, v in parse_qsl(body, keep_blank_values=True)}
    if "=" in body and "&" in body:
        return {f"form:{k}": v for k, v in parse_qsl(body, keep_blank_values=True)}
    return {}


def _flatten_json(obj: object, prefix: str, out: dict[str, str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten_json(v, f"{prefix}.{k}" if prefix else str(k), out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _flatten_json(v, f"{prefix}[{i}]", out)
    else:
        out[prefix or "<root>"] = "" if obj is None else str(obj)


def _collect(cap: Capture) -> dict[tuple[Location, str], str]:
    """Every field in one capture, keyed by (location, name)."""
    fields: dict[tuple[Location, str], list[str]] = {}

    def add(loc: Location, name: str, value: str) -> None:
        fields.setdefault((loc, name), []).append(value)

    for name, value in cap.headers:
        add(Location.HEADER, name.lower(), value)
    for name, value in cap.query:
        add(Location.QUERY, name, value)
    for name, value in cap.cookies:
        add(Location.COOKIE, name, value)
    for name, value in _flatten_body(cap).items():
        add(Location.BODY, name, value)

    # Join duplicates deterministically.
    return {key: ", ".join(vals) for key, vals in fields.items()}


def build_observations(captures: list[Capture]) -> list[Observation]:
    per_cap = [_collect(c) for c in captures]
    all_keys: list[tuple[Location, str]] = []
    seen: set[tuple[Location, str]] = set()
    for d in per_cap:
        for key in d:
            if key not in seen:
                seen.add(key)
                all_keys.append(key)
    obs: list[Observation] = []
    for loc, name in all_keys:
        values = [d.get((loc, name), "") for d in per_cap]
        present = [(loc, name) in d for d in per_cap]
        obs.append(Observation(location=loc, name=name, values=values, present=present))
    return obs


def _as_epoch(value: str) -> tuple[float, str] | None:
    """Interpret a value as a point in time. Returns ``(epoch_seconds, unit)``."""
    if _INT_RE.match(value):
        n = int(value)
        if len(value.lstrip("-")) == 13:
            return n / 1000.0, "ms"
        if len(value.lstrip("-")) == 10:
            return float(n), "s"
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.UTC)
    return dt.timestamp(), "iso"


def _classify_time(values: list[str], times: list[_dt.datetime | None]) -> tuple[bool, str]:
    units = set()
    skews: list[float] = []
    for value, t in zip(values, times, strict=False):
        parsed = _as_epoch(value)
        if parsed is None:
            return False, ""
        epoch, unit = parsed
        units.add(unit)
        if t is not None:
            skews.append(epoch - t.timestamp())
    if len(units) != 1:
        return False, ""
    unit = units.pop()
    if skews:
        avg = sum(skews) / len(skews)
        spread = max(skews) - min(skews)
        # Must track the capture time, not sit years away.
        if abs(avg) > 86400:
            return False, ""
        return True, f"{unit} since epoch, mean skew {avg:+.1f}s from capture time (spread {spread:.1f}s)"
    return True, f"{unit} since epoch"


def _classify_counter(values: list[str]) -> tuple[bool, str]:
    if len(values) < 2 or not all(_INT_RE.match(v) for v in values):
        return False, ""
    nums = [int(v) for v in values]
    diffs = {nums[i + 1] - nums[i] for i in range(len(nums) - 1)}
    if all(d > 0 for d in diffs):
        if len(diffs) == 1:
            return True, f"increments by {diffs.pop()}"
        return True, "monotonically increasing"
    return False, ""


def _sessions(captures: list[Capture]) -> list[str]:
    return [c.source.split("#", 1)[0] for c in captures]


def atoms_for(captures: list[Capture]) -> dict[str, list[str]]:
    """Build the derivation atom pool for a list of captures (every field's
    per-capture values, plus method and path)."""
    obs = build_observations(captures)
    atoms: dict[str, list[str]] = {f"{o.location.value}:{o.name}": list(o.values) for o in obs}
    atoms["method"] = [c.method for c in captures]
    atoms["path"] = [c.path for c in captures]
    return atoms


def _classify_persession(values: list[str], sessions: list[str]) -> bool:
    by_sess: dict[str, set[str]] = {}
    for v, s in zip(values, sessions, strict=True):
        by_sess.setdefault(s, set()).add(v)
    if len(by_sess) < 2:
        return False
    if any(len(vs) != 1 for vs in by_sess.values()):
        return False
    distinct = {next(iter(vs)) for vs in by_sess.values()}
    return len(distinct) == len(by_sess)


def _entropy_detail(values: list[str]) -> str:
    sample = values[0]
    bits = shannon_entropy(sample) * len(sample)
    lengths = {len(v) for v in values}
    length_note = (
        f"length {sample and len(sample)}" if len(lengths) == 1 else f"length {min(lengths)}-{max(lengths)}"
    )
    return f"{describe_alphabet(sample)}, {length_note}, ~{bits:.0f} bits entropy"


def _classify_core(
    values: list[str],
    sessions: list[str],
    times: list[_dt.datetime | None],
) -> tuple[FieldKind, str]:
    distinct = set(values)
    if len(distinct) == 1:
        return FieldKind.CONSTANT, ""
    if _classify_persession(values, sessions):
        return FieldKind.PER_SESSION, f"{len(set(sessions))} sessions, constant within each"
    is_time, detail = _classify_time(values, times)
    if is_time:
        return FieldKind.TIMESTAMP, detail
    is_counter, cdetail = _classify_counter(values)
    if is_counter:
        return FieldKind.COUNTER, cdetail
    return FieldKind.UNKNOWN, ""


def _component_summary(
    values: list[str], sep: str, nparts: int, sessions: list[str], times: list[_dt.datetime | None]
) -> str:
    parts_by_pos: list[list[str]] = [[] for _ in range(nparts)]
    for v in values:
        pieces = v.split(sep)
        for i in range(nparts):
            parts_by_pos[i].append(pieces[i])
    labels = []
    for i, col in enumerate(parts_by_pos):
        kind, detail = _classify_core(col, sessions, times)
        if kind is FieldKind.UNKNOWN:
            ent = shannon_entropy(col[0]) * len(col[0])
            if len(set(col)) == len(col) and ent > 20:
                kind = FieldKind.RANDOM
        label = kind.value + (f" ({detail})" if detail else "")
        labels.append(f"part{i + 1}={label}")
    return f"split by {sep!r} into {nparts}: " + ", ".join(labels)


def analyse_endpoint(
    captures: list[Capture],
    *,
    show_raw: bool = False,
    max_ops: int = 400_000,
    wordlist: list[str] | None = None,
) -> Analysis:
    """Classify every field of one endpoint's captures."""
    obs = build_observations(captures)
    sessions = _sessions(captures)
    times = [c.started_at for c in captures]
    n = len(captures)

    results: list[FieldResult] = []
    changing: list[Observation] = []

    # Pass 1: core classification.
    cores: dict[tuple[Location, str], tuple[FieldKind, str]] = {}
    for o in obs:
        if not all(o.present):
            # Field missing from some captures: note it, do not over-claim.
            kind = FieldKind.CONSTANT if len(set(o.values)) == 1 else FieldKind.UNKNOWN
            cores[(o.location, o.name)] = (kind, f"present in {sum(o.present)}/{n} captures")
            continue
        cores[(o.location, o.name)] = _classify_core(o.values, sessions, times)

    # Atom pool for derivation: every field's values (so a derived field can be
    # built from any other field), plus method and path as constants.
    atoms: dict[str, list[str]] = {}
    for o in obs:
        atoms[f"{o.location.value}:{o.name}"] = list(o.values)
    atoms["method"] = [c.method for c in captures]
    atoms["path"] = [c.path for c in captures]

    # Key candidates for HMAC. Per-session values are tried first: a key
    # "delivered in an earlier response" shows up as a per-session field, so it
    # is the most likely HMAC key and putting it first finds the recipe sooner.
    key_candidates: list[tuple[str, list[str]]] = []
    for want in (FieldKind.PER_SESSION, FieldKind.CONSTANT):
        for o in obs:
            if cores[(o.location, o.name)][0] is want:
                key_candidates.append((f"{o.location.value}:{o.name}", list(o.values)))
    for word in wordlist or []:
        key_candidates.append((f"wordlist:{word}", [word] * n))

    for o in obs:
        loc, name = o.location, o.name
        kind, detail = cores[(loc, name)]
        decoded = peel(o.values[0]) if o.values and o.values[0] else None
        derivation = None

        if kind is FieldKind.UNKNOWN and all(o.present):
            # Remove this field from its own atom pool, then search.
            target = list(o.values)
            sub_atoms = {k: v for k, v in atoms.items() if k != f"{loc.value}:{name}"}
            derivation, _tried = search_derivation(
                target, sub_atoms, key_candidates=key_candidates, max_ops=max_ops
            )
            if derivation is not None:
                kind = FieldKind.DERIVED
                detail = derivation.recipe
            else:
                # No construction: decide random vs unknown honestly.
                if len(set(o.values)) == n:
                    kind = FieldKind.RANDOM
                    detail = _entropy_detail(o.values)
                else:
                    detail = "changes across captures, no construction found"

        # Component classification when a value peels into a delimited tuple.
        if decoded is not None and kind in (FieldKind.RANDOM, FieldKind.DERIVED, FieldKind.UNKNOWN):
            inner_values = []
            layer = decoded
            for v in o.values:
                peeled = peel(v)
                inner_values.append(peeled.inner if peeled else v)
            split = split_delimited(inner_values)
            if split is not None:
                sep, nparts = split
                csum = _component_summary(inner_values, sep, nparts, sessions, times)
                detail = (detail + "; " if detail else "") + f"{layer.codec} -> {csum}"

        sample = o.values[0] if o.values else ""
        redacted = False
        if not show_raw and sample and looks_secret(name, sample):
            sample = redact_value(sample)
            redacted = True

        results.append(
            FieldResult(
                location=loc,
                name=name,
                kind=kind,
                detail=detail,
                sample=sample,
                decoded=decoded,
                derivation=derivation,
                redacted=redacted,
            )
        )
        if kind not in (FieldKind.CONSTANT,):
            changing.append(o)

    first = captures[0]
    analysis = Analysis(
        method=first.method,
        host=first.host,
        path=first.path,
        n_captures=n,
        fields=results,
    )
    if n < 2:
        analysis.notes.append("Only one capture: cannot tell constant from changing. Capture more.")
    return analysis
