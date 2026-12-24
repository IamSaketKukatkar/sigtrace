"""Self-contained HTML report with a strict Content-Security-Policy.

Everything is inline, every dynamic value is HTML-escaped, there are no
external scripts or styles, and the CSP forbids scripts entirely. Tables are
wrapped so nothing overflows on a narrow (375 px) screen.
"""

from __future__ import annotations

import datetime as _dt
from html import escape

from ..model import Analysis, Decoded, FieldKind

_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

_STYLE = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { font: 15px/1.5 -apple-system, Segoe UI, Roboto, sans-serif; margin: 0;
       padding: 1.5rem; background: #0b0d12; color: #e6e9ef; }
h1 { font-size: 1.4rem; margin: 0 0 .25rem; }
.sub { color: #9aa4b2; margin: 0 0 1.5rem; }
.ep { background: #141822; border: 1px solid #222838; border-radius: 10px;
      padding: 1rem 1.25rem; margin-bottom: 1.25rem; }
.ep h2 { font-size: 1.05rem; margin: 0 0 .75rem; word-break: break-all; }
.tw { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: .45rem .6rem; border-bottom: 1px solid #222838;
         vertical-align: top; overflow-wrap: anywhere; }
th { color: #9aa4b2; font-weight: 600; }
code { font-family: ui-monospace, Menlo, monospace; font-size: 13px; }
.k { display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-size: 12px;
     font-weight: 600; }
.k-derived { background: #16331f; color: #7ee29a; }
.k-timestamp { background: #0f2a3a; color: #74c7ec; }
.k-counter { background: #0f2a3a; color: #74c7ec; }
.k-random { background: #3a2a0f; color: #f0c674; }
.k-constant { background: #20242e; color: #9aa4b2; }
.k-per-session { background: #2a1f3a; color: #c6a0f6; }
.k-unknown { background: #3a1616; color: #f08a8a; }
.note { color: #f0c674; font-size: 13px; }
.recipe { color: #7ee29a; }
.dec { color: #9aa4b2; font-size: 13px; }
""".strip()


def _kind_class(kind: FieldKind) -> str:
    return f"k k-{kind.value}"


def _decoded_html(d: Decoded, depth: int = 0) -> str:
    inner = escape(d.inner[:200])
    row = (
        f'<div class="dec" style="margin-left:{depth}rem">'
        f"↳ {escape(d.codec)} ({escape(d.detail)}): <code>{inner}</code></div>"
    )
    for child in d.children:
        row += _decoded_html(child, depth + 1)
    return row


def _field_rows(analysis: Analysis) -> str:
    rows = []
    for f in analysis.fields:
        detail = escape(f.detail)
        if f.derivation is not None:
            detail = f'<span class="recipe">{escape(f.derivation.recipe)}</span>'
        sample = f"<code>{escape(f.sample)}</code>" if f.sample else ""
        dec = _decoded_html(f.decoded) if f.decoded else ""
        rows.append(
            "<tr>"
            f'<td><span class="{_kind_class(f.kind)}">{escape(f.kind.value)}</span></td>'
            f"<td>{escape(f.location.value)}</td>"
            f"<td><code>{escape(f.name)}</code></td>"
            f"<td>{detail}{dec}</td>"
            f"<td>{sample}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def render(analyses: list[Analysis]) -> str:
    now = _dt.datetime.now(tz=_dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    blocks = []
    for a in analyses:
        notes = "".join(f'<p class="note">note: {escape(n)}</p>' for n in a.notes)
        blocks.append(
            f'<div class="ep"><h2>{escape(a.method)} {escape(a.host)}{escape(a.path)} '
            f"<small>({a.n_captures} captures)</small></h2>{notes}"
            '<div class="tw"><table><thead><tr>'
            "<th>kind</th><th>where</th><th>name</th><th>how it is built</th><th>example</th>"
            f"</tr></thead><tbody>{_field_rows(a)}</tbody></table></div></div>"
        )
    body = "\n".join(blocks)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_CSP}">
<title>sigtrace report</title>
<style>{_STYLE}</style>
</head>
<body>
<h1>sigtrace request-signature report</h1>
<p class="sub">Generated {now}. Values are redacted unless produced with --raw.</p>
{body}
</body>
</html>
"""
