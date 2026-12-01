"""Write the results as Markdown, JSON and one HTML page."""

import html
import json
import time

from . import __version__
from .core import ALLOWED, DENIED, DIFFERENT, ERROR, OWNER, PARTIAL, SAME, summarise

LEGEND = [
    (SAME, "got the same data as the owner (finding)"),
    (PARTIAL, "got part of the owner's data (check by hand)"),
    (DIFFERENT, "got an answer with other content, usually the caller's own data"),
    (DENIED, "refused"),
    (ALLOWED, "same data, and the configuration allows it"),
    (ERROR, "network error or server error"),
]


def _cell_map(row):
    return {c.identity: c for c in row.cells}


def to_dict(rows, cfg):
    identities = cfg["identities"]
    return {
        "tool": "authz-matrix", "version": __version__,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "identities": list(identities),
        "warnings": list(cfg.get("warnings", [])),
        "findings": [{"title": f["title"], "kind": f["kind"], "request": f["row"].name, "method": f["row"].method,
                      "url": f["row"].url, "owner": f["row"].owner, "probably_public": f["public_like"],
                      "identities": [{"name": c.identity, "verdict": c.verdict, "status": c.status,
                                      "similarity": round(c.similarity, 3), "proof": c.proof} for c in f["cells"]]}
                     for f in summarise(rows, identities)],
        "matrix": [{"request": r.name, "method": r.method, "url": r.url, "owner": r.owner, "note": r.note,
                    "cells": [{"identity": c.identity, "verdict": c.verdict, "status": c.status, "length": c.length,
                               "similarity": round(c.similarity, 3), "note": c.note} for c in r.cells]} for r in rows],
    }


def to_json(rows, cfg):
    return json.dumps(to_dict(rows, cfg), indent=2)


def _short(cell):
    if cell is None:
        return "-"
    if cell.verdict == OWNER:
        return f"owner ({cell.status})"
    return f"{cell.verdict} ({cell.status})" if cell.status else cell.verdict


def to_markdown(rows, cfg):
    identities = cfg["identities"]
    names = list(identities)
    findings = summarise(rows, identities)
    sent = [r for r in rows if r.cells]
    out = ["# Access control matrix", "",
           f"{len(sent)} of {len(rows)} requests replayed as {len(names)} identities. "
           f"**{len(findings)} finding(s).**", ""]
    if cfg.get("warnings"):
        out += ["## Warnings", ""] + [f"- {w}" for w in cfg["warnings"]] + [""]
    out += ["## Findings", ""]
    if not findings:
        out += ["None. No identity received another identity's data.", ""]
    for number, finding in enumerate(findings, 1):
        row = finding["row"]
        out += [f"### {number}. {finding['title']}", "", f"- Request: `{row.method} {row.url}`",
                f"- Data belongs to: `{row.owner}`"]
        for cell in finding["cells"]:
            line = f"- `{cell.identity}` received {'the same data' if cell.verdict == SAME else 'part of the data'} "
            line += f"(HTTP {cell.status}, similarity {cell.similarity:.2f})"
            out.append(line + (f": {cell.note}" if cell.note else ""))
            out += [f"  - shared value: `{p}`" for p in cell.proof]
        if finding["public_like"]:
            out.append("- Every identity, signed in or not, got this answer. If the content is meant to be public, "
                       "add all identities to `allow` for this request.")
        out.append("")
    out += ["## Matrix", "", "| Request | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for row in rows:
        cells = _cell_map(row)
        if not row.cells:
            out.append(f"| {row.name} | " + " | ".join(["-"] * len(names)) + " |")
            continue
        out.append(f"| {row.name} | " + " | ".join(_short(cells.get(n)) for n in names) + " |")
    notes = [r for r in rows if r.note]
    if notes:
        out += ["", "## Notes", ""] + [f"- {r.name}: {r.note}" for r in notes]
    out += ["", "## Legend", ""] + [f"- **{k}**: {v}" for k, v in LEGEND] + [""]
    return "\n".join(out)


_CSS = """
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--same:#ffd9d6;--partial:#ffe9c2;--denied:#d8f1dd;
--diff:#e7ebf0;--allowed:#dbe8ff;--error:#ecdcf5}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--same:#6b2320;
--partial:#5e4413;--denied:#1d4a2a;--diff:#262b33;--allowed:#1f3a66;--error:#46285a}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;padding:24px 16px}
main{max-width:1200px;margin:auto}h1{margin:0 0 4px}p.sub{color:var(--muted);margin:0 0 24px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border:1px solid var(--line);padding:6px 10px;
text-align:left;white-space:nowrap}td.req{white-space:normal;min-width:220px}td small{color:var(--muted);display:block}
.SAME{background:var(--same);font-weight:600}.PARTIAL{background:var(--partial)}.DENIED{background:var(--denied)}
.DIFFERENT{background:var(--diff)}.ALLOWED{background:var(--allowed)}.ERROR{background:var(--error)}
.finding{border:1px solid var(--line);border-left:5px solid #d6453d;padding:10px 14px;margin:0 0 12px;border-radius:4px}
.finding h3{margin:0 0 6px;font-size:16px}code{font:13px ui-monospace,monospace}ul{margin:4px 0;padding-left:20px}
"""


def to_html(rows, cfg):
    identities = cfg["identities"]
    names = list(identities)
    findings = summarise(rows, identities)
    esc = html.escape
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             f"<title>Access control matrix</title><style>{_CSS}</style></head><body><main>",
             "<h1>Access control matrix</h1>",
             f"<p class='sub'>{len([r for r in rows if r.cells])} of {len(rows)} requests replayed as {len(names)} "
             f"identities. {len(findings)} finding(s). Generated {esc(time.strftime('%Y-%m-%d %H:%M'))}.</p>",
             ]
    if cfg.get("warnings"):
        parts.append("<h2>Warnings</h2><ul>" + "".join(f"<li>{esc(w)}</li>" for w in cfg["warnings"]) + "</ul>")
    parts.append("<h2>Findings</h2>")
    if not findings:
        parts.append("<p>None. No identity received another identity's data.</p>")
    for finding in findings:
        row = finding["row"]
        parts.append(f"<div class='finding'><h3>{esc(finding['title'])}</h3><code>{esc(row.method)} {esc(row.url)}"
                     f"</code><ul><li>Data belongs to <code>{esc(row.owner)}</code></li>")
        for cell in finding["cells"]:
            proof = "".join(f"<li>shared value: <code>{esc(p)}</code></li>" for p in cell.proof)
            parts.append(f"<li><code>{esc(cell.identity)}</code>: {cell.verdict}, HTTP {cell.status}, similarity "
                         f"{cell.similarity:.2f}{' - ' + esc(cell.note) if cell.note else ''}"
                         f"{'<ul>' + proof + '</ul>' if proof else ''}</li>")
        if finding["public_like"]:
            parts.append("<li>Every identity got this answer; it may be public content.</li>")
        parts.append("</ul></div>")
    parts.append("<h2>Matrix</h2><div class='wrap'><table><thead><tr><th>Request</th>"
                 + "".join(f"<th>{esc(n)}</th>" for n in names) + "</tr></thead><tbody>")
    for row in rows:
        cells = _cell_map(row)
        parts.append(f"<tr><td class='req'>{esc(row.name)}<small>{esc(row.note)}</small></td>")
        for name in names:
            cell = cells.get(name)
            if cell is None:
                parts.append("<td>-</td>")
            else:
                label = "owner" if cell.verdict == OWNER else cell.verdict
                parts.append(f"<td class='{cell.verdict}' title='{esc(cell.note)}'>{label}<small>HTTP {cell.status}"
                             f" &middot; {cell.length} B</small></td>")
        parts.append("</tr>")
    parts.append("</tbody></table></div><h2>Legend</h2><ul>"
                 + "".join(f"<li><b>{k}</b>: {esc(v)}</li>" for k, v in LEGEND) + "</ul></main></body></html>")
    return "".join(parts)
