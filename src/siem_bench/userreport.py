"""Human-readable reports for the v0.3 user commands: one block list, two renderings.

``render_markdown`` and ``render_html`` take the same blocks, so the two
reports never disagree. The HTML is a single self-contained file (inline
CSS, no scripts, no external resources). Every value from the logs or the
rules is escaped: log data is untrusted input.

Blocks::

    ("h2", text) / ("h3", text)
    ("p", text)
    ("kv", [(key, value), ...])          # definition table
    ("table", headers, rows)            # rows: lists of cells
    ("list", [text, ...])
    ("note", text)                       # highlighted remark
"""

from __future__ import annotations

import html
from typing import Any

Block = tuple[Any, ...]

CSS = """
:root { color-scheme: light dark; --fg:#1d1f23; --bg:#ffffff; --muted:#5b616b; --line:#d9dce1; --head:#f3f4f6; --note:#fff7e0; }
@media (prefers-color-scheme: dark) { :root { --fg:#e6e7ea; --bg:#16181c; --muted:#a3a8b2; --line:#3a3e46; --head:#23262c; --note:#3a3320; } }
body { font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--fg); background: var(--bg); max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }
h1 { font-size: 1.6rem; margin-bottom: .2rem; } h2 { font-size: 1.25rem; margin-top: 2rem; border-bottom: 1px solid var(--line); padding-bottom: .2rem; }
h3 { font-size: 1.05rem; margin-top: 1.4rem; }
p.sub { color: var(--muted); margin-top: 0; }
table { border-collapse: collapse; width: 100%; margin: .6rem 0 1rem; font-size: 14px; }
th, td { border: 1px solid var(--line); padding: .3rem .5rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: var(--head); font-weight: 600; }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
table.kv th { width: 30%; }
div.note { background: var(--note); border: 1px solid var(--line); padding: .5rem .8rem; border-radius: 4px; margin: .8rem 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
"""


def _cell_md(v: Any) -> str:
    s = "" if v is None else str(v)
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # review n1: no raw HTML in Markdown
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def _esc_md(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_markdown(title: str, subtitle: str, blocks: list[Block]) -> str:
    out = [f"# {title}", "", subtitle, ""]
    for b in blocks:
        kind = b[0]
        if kind in ("h2", "h3"):
            out += [("## " if kind == "h2" else "### ") + _esc_md(b[1]), ""]
        elif kind == "p":
            out += [_esc_md(b[1]), ""]
        elif kind == "note":
            out += [f"> {_esc_md(b[1])}", ""]
        elif kind == "list":
            out += [f"- {_cell_md(x)}" for x in b[1]] + [""]
        elif kind == "kv":
            out += ["| | |", "|---|---|"] + [f"| {_cell_md(k)} | {_cell_md(v)} |" for k, v in b[1]] + [""]
        elif kind == "table":
            headers, rows = b[1], b[2]
            if not rows:
                out += ["(none)", ""]
                continue
            out += ["| " + " | ".join(_cell_md(h) for h in headers) + " |", "|" + "---|" * len(headers)]
            out += ["| " + " | ".join(_cell_md(c) for c in r) + " |" for r in rows] + [""]
    return "\n".join(out).rstrip() + "\n"


def _td(v: Any) -> str:
    cls = ' class="num"' if isinstance(v, (int, float)) and not isinstance(v, bool) else ""
    return f"<td{cls}>{html.escape('' if v is None else str(v))}</td>"


def render_html(title: str, subtitle: str, blocks: list[Block]) -> str:
    e = html.escape
    out = ["<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>{e(title)}</title><style>{CSS}</style></head><body>",
           f"<h1>{e(title)}</h1>", f'<p class="sub">{e(subtitle)}</p>']
    for b in blocks:
        kind = b[0]
        if kind in ("h2", "h3"):
            out.append(f"<{kind}>{e(b[1])}</{kind}>")
        elif kind == "p":
            out.append(f"<p>{e(b[1])}</p>")
        elif kind == "note":
            out.append(f'<div class="note">{e(b[1])}</div>')
        elif kind == "list":
            out.append("<ul>" + "".join(f"<li>{e(str(x))}</li>" for x in b[1]) + "</ul>")
        elif kind == "kv":
            out.append('<table class="kv">' + "".join(f"<tr><th>{e(str(k))}</th>{_td(v)}</tr>" for k, v in b[1]) + "</table>")
        elif kind == "table":
            headers, rows = b[1], b[2]
            if not rows:
                out.append("<p>(none)</p>")
                continue
            out.append("<table><thead><tr>" + "".join(f"<th>{e(str(h))}</th>" for h in headers) + "</tr></thead><tbody>")
            out.extend("<tr>" + "".join(_td(c) for c in r) + "</tr>" for r in rows)
            out.append("</tbody></table>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"
