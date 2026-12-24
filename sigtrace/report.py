"""Render an :class:`Analysis` as terminal text or JSON."""

from __future__ import annotations

import json

from .model import Analysis, Decoded, FieldKind, FieldResult

# Order fields are shown in: the interesting kinds first.
_KIND_ORDER = {
    FieldKind.DERIVED: 0,
    FieldKind.TIMESTAMP: 1,
    FieldKind.COUNTER: 2,
    FieldKind.RANDOM: 3,
    FieldKind.PER_SESSION: 4,
    FieldKind.UNKNOWN: 5,
    FieldKind.CONSTANT: 6,
}


def _decoded_dict(d: Decoded | None) -> dict | None:
    if d is None:
        return None
    return {
        "codec": d.codec,
        "detail": d.detail,
        "inner": d.inner,
        "children": [_decoded_dict(c) for c in d.children],
    }


def to_dict(analysis: Analysis) -> dict:
    fields = []
    for f in analysis.fields:
        entry = {
            "location": f.location.value,
            "name": f.name,
            "kind": f.kind.value,
            "detail": f.detail,
            "sample": f.sample,
            "redacted": f.redacted,
        }
        if f.decoded is not None:
            entry["decoded"] = _decoded_dict(f.decoded)
        if f.derivation is not None:
            entry["derivation"] = {
                "recipe": f.derivation.recipe,
                "confirmed": f.derivation.confirmed,
                "total": f.derivation.total,
                "inputs": f.derivation.inputs,
                "key_source": f.derivation.key_source,
            }
        fields.append(entry)
    return {
        "method": analysis.method,
        "host": analysis.host,
        "path": analysis.path,
        "captures": analysis.n_captures,
        "notes": analysis.notes,
        "fields": fields,
    }


def to_json(analyses: list[Analysis]) -> str:
    return json.dumps(
        {"sigtrace": "0.1.0", "endpoints": [to_dict(a) for a in analyses]},
        indent=2,
        ensure_ascii=False,
    )


def _sorted_fields(analysis: Analysis) -> list[FieldResult]:
    return sorted(
        analysis.fields,
        key=lambda f: (_KIND_ORDER.get(f.kind, 9), f.location.value, f.name),
    )


def to_terminal(analysis: Analysis, *, color: bool = False) -> str:
    out: list[str] = []
    out.append(f"{analysis.method} {analysis.host}{analysis.path}  ({analysis.n_captures} captures)")
    for note in analysis.notes:
        out.append(f"  note: {note}")
    out.append("")
    for f in _sorted_fields(analysis):
        head = f"  [{f.kind.value:<11}] {f.location.value}:{f.name}"
        if f.detail:
            head += f"  {f.detail}"
        out.append(head)
        if f.kind is not FieldKind.CONSTANT and f.sample:
            out.append(f"               e.g. {f.sample}")
        if f.decoded is not None:
            out.append(_decoded_text(f.decoded, indent=15))
    return "\n".join(out)


def _decoded_text(d: Decoded, indent: int) -> str:
    pad = " " * indent
    lines = [f"{pad}decoded: {d.codec} ({d.detail}) -> {_clip(d.inner)}"]
    for child in d.children:
        lines.append(_decoded_text(child, indent + 2))
    return "\n".join(lines)


def _clip(text: str, limit: int = 80) -> str:
    text = text.replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def summary_line(analyses: list[Analysis]) -> str:
    n_fields = sum(len(a.fields) for a in analyses)
    n_derived = sum(1 for a in analyses for f in a.fields if f.kind is FieldKind.DERIVED)
    return (
        f"sigtrace 0.1.0: {len(analyses)} endpoint(s), {n_fields} field(s), "
        f"{n_derived} derived construction(s) recovered"
    )
