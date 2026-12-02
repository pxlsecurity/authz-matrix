"""Write the results as Markdown, JSON and one HTML page."""

import html
import json
import time

from . import __version__
from .core import ALLOWED, DENIED, DIFFERENT, EMPTY, ERROR, OWNER, PARTIAL, SAME, summarise

LEGEND = [
    (SAME, "got the same data as the owner (finding)"),
    (PARTIAL, "got part of the owner's data (check by hand)"),
    (DIFFERENT, "got an answer with other content, usually the caller's own data"),
    (DENIED, "refused"),
    (ALLOWED, "same data, and the configuration allows it"),
    (EMPTY, "same answer, but the owner's answer holds no data: proves nothing"),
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


def _who(cell):
    what = "the same data" if cell.verdict == SAME else "part of the data"
    return f"`{cell.identity}` ({what}, HTTP {cell.status}, similarity {cell.similarity:.2f})"


def _proof(finding, limit=4):
    """A few values the owner and the other identity both received, shown once per finding."""
    for cell in finding["cells"]:
        if cell.proof:
            return cell.proof[:limit]
    return []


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
        out.append("- Received by: " + ", ".join(_who(c) for c in finding["cells"]))
        out += [f"- {c.identity}: {c.note}" for c in finding["cells"] if c.note]
        out += [f"  - shared value: `{p}`" for p in _proof(finding)]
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
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--card:#f6f7f9;--same:#ffd9d6;--samefg:#8c1d18;
--partial:#ffe9c2;--denied:#d8f1dd;--diff:#eceff3;--allowed:#dbe8ff;--error:#ecdcf5;--owner:#f6f7f9}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--card:#1c1f25;
--same:#7a2622;--samefg:#ffd9d6;--partial:#5e4413;--denied:#1d4a2a;--diff:#262b33;--allowed:#1f3a66;--error:#46285a;
--owner:#1c1f25}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;
padding:24px 16px}main{max-width:1200px;margin:auto}h1{margin:0 0 4px}h2{margin:30px 0 12px}
p.sub{color:var(--muted);margin:0 0 20px}p.sub b{color:var(--fg)}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border:1px solid var(--line);padding:7px 10px;
text-align:left;white-space:nowrap;vertical-align:top}th{font-size:13px;color:var(--muted)}
td.req{white-space:normal;min-width:240px}td small{color:var(--muted);display:block;font-weight:400;font-size:12px;
overflow-wrap:anywhere}td{font-weight:600;font-size:13px}td.req{font-size:15px;font-weight:400}
.SAME{background:var(--same);color:var(--samefg)}.SAME small{color:var(--samefg)}.PARTIAL{background:var(--partial)}
.EMPTY{background:var(--diff);font-weight:400}.DENIED{background:var(--denied)}.DIFFERENT{background:var(--diff)}.ALLOWED{background:var(--allowed)}
.ERROR{background:var(--error)}.OWNER{background:var(--owner);font-weight:400}td.none{color:var(--muted);font-weight:400}
.legend{color:var(--muted);font-size:13px;line-height:2}.legend span{padding:2px 7px;border-radius:4px;font-weight:600;
color:var(--fg)}.legend span.SAME{color:var(--samefg)}
.finding{border:1px solid var(--line);border-left:5px solid #d6453d;padding:10px 14px;margin:0 0 12px;border-radius:6px;
background:var(--card)}.finding h3{margin:0 0 6px;font-size:16px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}ul{margin:4px 0;padding-left:20px}
"""


def to_html(rows, cfg):
    identities = cfg["identities"]
    names = list(identities)
    findings = summarise(rows, identities)
    esc = html.escape
    sent = len([r for r in rows if r.cells])
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             f"<title>Access control matrix</title><style>{_CSS}</style></head><body><main>",
             "<h1>Access control matrix</h1>",
             f"<p class='sub'>{sent} of {len(rows)} requests replayed as {len(names)} identities. "
             f"<b>{len(findings)} finding(s).</b> Generated {esc(time.strftime('%Y-%m-%d %H:%M'))}.</p>"]
    if cfg.get("warnings"):
        parts.append("<h2>Warnings</h2><ul>" + "".join(f"<li>{esc(w)}</li>" for w in cfg["warnings"]) + "</ul>")
    parts.append("<div class='wrap'><table><thead><tr><th>Request</th>"
                 + "".join(f"<th>{esc(n)}</th>" for n in names) + "</tr></thead><tbody>")
    for row in rows:
        cells = _cell_map(row)
        parts.append(f"<tr><td class='req'><b>{esc(row.name)}</b><small>{esc(row.method)} "
                     f"{esc(row.url)}</small>" + (f"<small>{esc(row.note)}</small>" if row.note else "") + "</td>")
        for name in names:
            cell = cells.get(name)
            if cell is None:
                parts.append("<td class='none'>not sent</td>")
            else:
                label = "owner" if cell.verdict == OWNER else cell.verdict
                parts.append(f"<td class='{cell.verdict}' title='{esc(cell.note)}'>{label}<small>HTTP {cell.status}"
                             f" &middot; {cell.length} B</small></td>")
        parts.append("</tr>")
    parts.append("</tbody></table></div><p class='legend'>"
                 + " ".join(f"<span class='{k}'>{k}</span> {esc(v)}." for k, v in LEGEND) + "</p>")
    parts.append("<h2>Findings</h2>")
    if not findings:
        parts.append("<p>None. No identity received another identity's data.</p>")
    for number, finding in enumerate(findings, 1):
        row = finding["row"]
        who = ", ".join(f"<b>{esc(c.identity)}</b> ({'same data' if c.verdict == SAME else 'part of the data'}, "
                        f"HTTP {c.status})" for c in finding["cells"])
        proof = "".join(f"<li><code>{esc(p)}</code></li>" for p in _proof(finding))
        notes = "".join(f"<li>{esc(c.identity)}: {esc(c.note)}</li>" for c in finding["cells"] if c.note)
        parts.append(f"<div class='finding'><h3>{number}. {esc(finding['title'])}</h3><code>{esc(row.method)} "
                     f"{esc(row.url)}</code><ul><li>Data belongs to <b>{esc(row.owner)}</b>. Also received by {who}.</li>"
                     + (f"<li>Values both received:<ul>{proof}</ul></li>" if proof else "") + notes
                     + ("<li>Every identity got this answer; it may be public content.</li>" if finding["public_like"] else "")
                     + "</ul></div>")
    parts.append("</main></body></html>")
    return "".join(parts)
