"""Write-permission sweep: send every write endpoint with an empty body and see who is refused.

A request that changes data normally names the record and the new values in its body. Sent with an empty body it
cannot change an existing record, but the server still has to decide whether this caller may use the operation:

- 401 or 403: the permission was checked, and the caller was refused.
- 400, 409, 415, 422: the request passed the permission check and was stopped by input validation.
- 2xx: the server accepted an empty write. A create operation that does not validate its input may have stored an
  empty record, so this is for test environments and test accounts.

Identifiers in the address are replaced by values that cannot exist, the query string is dropped, and operations
that act without a body (sign out everywhere, run a job) are left out unless asked for by name.
"""

import html
import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from . import __version__
from .core import ConfigError, _headers_for, _looks_denied, in_scope, load_json, refusals

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
REFUSED, REACHED, ACCEPTED, UNCLEAR, ERROR = "REFUSED", "REACHED", "ACCEPTED", "UNCLEAR", "ERROR"
LEGEND = [
    (REFUSED, "401, 403 or a redirect to sign-in: the permission was checked and the caller was refused."),
    (REACHED, "400, 409, 415 or 422: the request got past the permission check and was stopped by input validation."),
    (ACCEPTED, "2xx: the server accepted a write with an empty body. If it creates records, an empty one may now exist."),
    (UNCLEAR, "404, 405 and similar: the address or method was not found for this caller. This proves nothing."),
    (ERROR, "Network error, rate limit or 5xx."),
]

# Operations that do something without needing a body. They are skipped unless selected with --include.
ACTION = re.compile(r"(?:^|[/_.\-:])(log-?out|sign-?out|revoke\w*|reset\w*|delete\w*|remove\w*|purge|wipe|clear\w*|"
                    r"cancel\w*|run|execute|exec|trigger|start|stop|restart|reboot|shutdown|send\w*|notify|publish|"
                    r"deploy|import|sync|rebuild|reindex|approve|reject|pay|payouts?|charge|refund|transfer|withdraw|"
                    r"activate|deactivate|disable|enable|lock|unlock|archive|restore|retry|resend|invite|"
                    r"regenerate|rotate|flush|migrate|close|terminate|kill|erase|erasure\w*|checkout|confirm\w*|accept|"
                    r"decline|complete|finali[sz]e|commit|subscribe|unsubscribe|upgrade|downgrade|promote|demote|ban|"
                    r"suspend|block|unblock|merge|clone|duplicate|backup|generate\w*|truncate|destroy|drop|void|"
                    r"claim|redeem|spend|burn|grant|settle\w*|unlink|detach|disconnect|deprovision|unregister|"
                    r"expire|invalidate|impersonate|elevate|escalate|assign|unassign|empty|nuke)(?:$|[/_.\-:?])", re.I)
SENSITIVE = re.compile(r"admin|manage|setting|config|role|permission|privilege|tenant|organi[sz]ation|billing|payment|"
                       r"user|account|key|secret|token|webhook|audit|policy|license|licence", re.I)

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_PLACEHOLDER = re.compile(r"\{[^{}/]*\}|:[A-Za-z_]\w*$|^<[^<>/]*>$")
NIL_UUID = "00000000-0000-4000-8000-000000000000"


def action_path(path):
    """The address as the ACTION pattern should read it (report by Mehmet): percent-encoding undone (repeatedly, so
    double encoding does not hide a verb), ;path-parameters removed and camelCase or PascalCase words split, so
    /api/%64elete, /api/delete;jsessionid=x and /api/bulkDelete all read as a delete. Words stay whole: runtime-info
    does not read as run."""
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    path = strip_path_params(path)
    path = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", path)
    return re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "-", path)


def action_in(path):
    """The verb that makes an address look like an operation that acts without a body, or ""."""
    match = ACTION.search(action_path(path))
    return match.group(1) if match else ""


def strip_path_params(path):
    """/a;jsessionid=x/b becomes /a/b. Path parameters often carry a session, and are not part of the operation."""
    return "/".join(segment.split(";", 1)[0] for segment in path.split("/"))


def neutral_segment(segment):
    """Replace a path segment that identifies a record by one that cannot exist. Returns (segment, changed)."""
    if not segment:
        return segment, False
    if _PLACEHOLDER.search(segment):
        return "0", True
    if segment.isdigit():
        return "0", True
    if _UUID.match(segment):
        return NIL_UUID, True
    if re.fullmatch(r"[0-9a-fA-F]{16,}", segment):
        return "0" * len(segment), True
    # long mixed tokens (encoded identifiers); ordinary words and short slugs are left alone
    if len(segment) >= 16 and re.fullmatch(r"[A-Za-z0-9_\-=]+", segment) and re.search(r"\d", segment) \
            and re.search(r"[A-Za-z]", segment):
        return "0" * len(segment), True
    return segment, False


@dataclass
class Target:
    method: str
    url: str
    name: str
    original: str
    headers: dict = field(default_factory=dict)
    form: bool = False
    replaced: int = 0
    skip: str = ""
    allow: set = field(default_factory=set)
    cells: dict = field(default_factory=dict)      # identity -> (verdict, status, snippet)


def _load_endpoints(path):
    """A request list (authz-matrix format) or spa-endpoint-map's endpoints.json."""
    data = load_json(path)
    if isinstance(data, dict) and isinstance(data.get("endpoints"), list):
        return [{"method": e.get("method", ""), "path": e.get("path", "")} for e in data["endpoints"]
                if e.get("kind", "api") == "api"]
    if isinstance(data, list):
        return data
    raise ConfigError(f"{path}: expected a request list or the endpoints.json written by spa-endpoint-map")


def plan(cfg, endpoints_file=None, include=None, skip=None, only=None, base_path=""):
    """Decide what would be sent. Nothing is sent here."""
    specs = [dict(s) for s in cfg["requests"]]
    if endpoints_file:
        specs += _load_endpoints(endpoints_file)
    include = [re.compile(p, re.I) for p in include or []]
    skip = [re.compile(p, re.I) for p in skip or []]
    targets, seen = [], set()
    for spec in specs:
        method = str(spec.get("method", "GET")).upper().rstrip("?")
        if method not in WRITE_METHODS:
            continue
        raw = spec.get("url") or spec.get("path") or ""
        raw = raw.replace("{base}", base_path) if "{base}" in raw else raw
        full = raw if re.match(r"https?://", raw, re.I) else urljoin(cfg["base_url"], raw)
        parts = urlsplit(full)
        segments, replaced = [], 0
        for segment in strip_path_params(parts.path).split("/"):
            new, changed = neutral_segment(segment)
            replaced += changed
            segments.append(new)
        path = "/".join(segments)
        url = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        key = (method, url)
        if key in seen:
            continue
        seen.add(key)
        content_type = next((v for k, v in (spec.get("headers") or {}).items() if k.lower() == "content-type"), "")
        target = Target(method=method, url=url, name=f"{method} {path or '/'}", original=raw,
                        headers={k: v for k, v in (spec.get("headers") or {}).items() if k.lower() != "content-type"},
                        form="urlencoded" in content_type.lower(), replaced=replaced, allow=set(spec.get("allow", [])))
        targets.append(target)
        wanted = any(p.search(target.name) for p in include)
        if not parts.netloc or not in_scope(url, cfg["scope"]):
            target.skip = "out of scope"
        elif refusals(cfg["identities"], url, cfg):
            target.skip = "not sent: " + "; ".join(refusals(cfg["identities"], url, cfg))
        elif only and not any(token in target.name for token in only):
            target.skip = "not selected"
        elif any(p.search(target.name) for p in skip):
            target.skip = "left out with --skip"
        elif method == "DELETE" and not replaced and not wanted:
            target.skip = "DELETE without an identifier in the address may remove a whole collection"
        elif action_in(path) and not wanted:
            target.skip = f"looks like an operation that acts without a body ('{action_in(path)}')"
    return targets


def classify(resp, cfg):
    if resp.error:
        return ERROR
    if _looks_denied(resp, cfg["denied_patterns"]) and resp.status not in (404, 405):
        return REFUSED
    if 200 <= resp.status < 300:
        return ACCEPTED
    if resp.status in (400, 409, 411, 412, 413, 415, 422, 428):
        return REACHED
    if resp.status == 429 or resp.status >= 500:
        return ERROR
    return UNCLEAR


def _snippet(resp):
    text = re.sub(r"\s+", " ", resp.text).strip()
    return resp.error or (text[:140] + ("..." if len(text) > 140 else ""))


def sweep(cfg, client, targets, identities=None, progress=None):
    names = identities or list(cfg["identities"])
    todo = [t for t in targets if not t.skip]
    for index, target in enumerate(todo, 1):
        for name in names:
            headers = _headers_for(target.headers, cfg["identities"][name], cfg["identities"], target.url, cfg)
            headers["Content-Type"] = "application/x-www-form-urlencoded" if target.form else "application/json"
            resp = client.send(target.method, target.url, headers, "" if target.form else "{}")
            target.cells[name] = (classify(resp, cfg), resp.status, _snippet(resp))
            if resp.status == 429:
                raise ConfigError("the server answered 429 (too many requests): lower --rate and run again")
        if progress:
            progress(index, len(todo), target)
    return names


def findings(cfg, targets, names):
    """Clear findings (a write that needs no sign-in) and the list a person has to judge."""
    no_auth, review = [], []
    for target in targets:
        if target.skip:
            continue
        open_to = [n for n in names if cfg["identities"][n].anonymous and target.cells[n][0] in (REACHED, ACCEPTED)]
        if open_to:
            no_auth.append((target, open_to))
        signed = [n for n in names if not cfg["identities"][n].anonymous and n not in target.allow
                  and target.cells[n][0] in (REACHED, ACCEPTED)]
        if signed and not open_to:              # already reported above when no sign-in is needed
            refused_someone = any(target.cells[n][0] == REFUSED for n in names if not cfg["identities"][n].anonymous)
            review.append((target, signed, bool(SENSITIVE.search(target.name)), refused_someone))
    review.sort(key=lambda item: (not item[2], item[0].name))
    return no_auth, review


def _same_for_all(target, names):
    answers = {target.cells[n][1:] for n in names}
    return len(names) > 1 and len(answers) == 1 and target.cells[names[0]][0] in (REACHED, ACCEPTED)


def to_dict(cfg, targets, names, sent):
    no_auth, review = findings(cfg, targets, names)
    return {
        "tool": "authz-matrix", "version": __version__, "mode": "writes", "requests_sent": sent,
        "identities": names,
        "no_sign_in_needed": [{"endpoint": t.name, "identities": who} for t, who in no_auth],
        "to_review": [{"endpoint": t.name, "identities": who, "sensitive_looking": s} for t, who, s, _ in review],
        "endpoints": [{"endpoint": t.name, "url": t.url, "seen_as": t.original, "skipped": t.skip,
                       "answers": {n: {"verdict": c[0], "status": c[1], "answer": c[2]} for n, c in t.cells.items()}}
                      for t in targets],
    }


def to_json(cfg, targets, names, sent):
    return json.dumps(to_dict(cfg, targets, names, sent), indent=2)


def plan_markdown(targets):
    send = [t for t in targets if not t.skip]
    out = ["# Write-permission sweep: plan", "", f"{len(send)} request(s) would be sent to each identity, "
           f"{len(targets) - len(send)} left out. Nothing has been sent.", "",
           "Read the list before sending. Each request goes out with an empty body, identifiers in the address "
           "replaced and the query string removed. Take out anything that could act without a body with `--skip`. "
           "Use a test environment or test accounts: a create operation without input validation can store an empty "
           "record.", "",
           "## Would be sent", "", "| Request | Seen as |", "|---|---|"]
    out += [f"| `{t.name}` | `{t.original}` |" for t in send] or ["| - | - |"]
    out += ["", "## Left out", "", "| Request | Why |", "|---|---|"]
    out += [f"| `{t.name}` | {t.skip} |" for t in targets if t.skip] or ["| - | - |"]
    return "\n".join(out) + "\n"


def to_markdown(cfg, targets, names, sent):
    no_auth, review = findings(cfg, targets, names)
    done = [t for t in targets if not t.skip]
    out = ["# Write-permission sweep", "", f"{len(done)} write endpoint(s) sent with an empty body as "
           f"{len(names)} identit{'y' if len(names) == 1 else 'ies'} ({sent} requests). "
           f"{len(targets) - len(done)} left out.", "",
           "An empty body cannot change an existing record. The answer shows whether the caller was refused before "
           "the server looked at the input. Where a cell says ACCEPTED on a create operation, an empty record may "
           "have been stored: remove it if the test data matters.", ""]
    out += [f"## Writes that need no sign-in ({len(no_auth)})", ""]
    out += [f"- `{t.name}`: {', '.join(who)} got `{t.cells[who[0]][1]}` ({t.cells[who[0]][2]})" for t, who in no_auth] or ["None."]
    out += ["", f"## To review ({len(review)})", "",
            "These callers got past the permission check. That is correct when the role is meant to use the "
            "operation. Check each line against what the role should be able to do.", ""]
    for t, who, sensitive, split in review:
        marks = [m for m, on in (("sensitive-looking address", sensitive), ("another signed-in identity was refused", split),
                                 ("every identity got the same answer: may be a generic reply", _same_for_all(t, names))) if on]
        out.append(f"- `{t.name}`: {', '.join(who)}" + (f" ({'; '.join(marks)})" if marks else ""))
    if not review:
        out.append("None.")
    out += ["", "## Matrix", "", "| Request | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for t in done:
        out.append(f"| `{t.name}` | " + " | ".join(f"{t.cells[n][0]} {t.cells[n][1] or ''}".strip() for n in names) + " |")
    skipped = [t for t in targets if t.skip]
    if skipped:
        out += ["", "## Left out", ""] + [f"- `{t.name}`: {t.skip}" for t in skipped]
    out += ["", "## Legend", ""] + [f"- **{k}**: {v}" for k, v in LEGEND] + [""]
    return "\n".join(out)


_CSS = """
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--card:#f6f7f9;--bad:#ffd9d6;--badfg:#8c1d18;
--warn:#ffe9c2;--good:#d8f1dd;--plain:#eceff3;--error:#ecdcf5}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--card:#1c1f25;
--bad:#7a2622;--badfg:#ffd9d6;--warn:#5e4413;--good:#1d4a2a;--plain:#262b33;--error:#46285a}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;
padding:24px 16px}main{max-width:1200px;margin:auto}h1{margin:0 0 4px}h2{margin:30px 0 12px}
p.sub{color:var(--muted);margin:0 0 20px}p.sub b{color:var(--fg)}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border:1px solid var(--line);padding:7px 10px;
text-align:left;white-space:nowrap;vertical-align:top}th{font-size:13px;color:var(--muted)}
td.req{white-space:normal;min-width:260px;font-weight:400}td{font-weight:600;font-size:13px}
td small{color:var(--muted);display:block;font-weight:400;font-size:12px;white-space:normal;overflow-wrap:anywhere;max-width:260px}
.ACCEPTED{background:var(--bad);color:var(--badfg)}.ACCEPTED small{color:var(--badfg)}.REACHED{background:var(--warn)}
.REFUSED{background:var(--good)}.UNCLEAR{background:var(--plain);font-weight:400}.ERROR{background:var(--error)}
.legend{color:var(--muted);font-size:13px;line-height:2}.legend span{padding:2px 7px;border-radius:4px;font-weight:600;
color:var(--fg)}.legend span.ACCEPTED{color:var(--badfg)}
.finding{border:1px solid var(--line);border-left:5px solid #d6453d;padding:10px 14px;margin:0 0 12px;border-radius:6px;
background:var(--card)}.finding.review{border-left-color:#c58a00}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}ul{margin:4px 0;padding-left:20px}
"""


def to_html(cfg, targets, names, sent):
    esc = html.escape
    no_auth, review = findings(cfg, targets, names)
    done = [t for t in targets if not t.skip]
    out = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>Write-permission sweep</title><style>{_CSS}</style>"
           "</head><body><main><h1>Write-permission sweep</h1>",
           f"<p class='sub'><b>{len(done)}</b> write endpoints sent with an empty body as <b>{len(names)}</b> identities "
           f"({sent} requests). <b>{len(no_auth)}</b> need no sign-in, <b>{len(review)}</b> to review. An empty body "
           "cannot change an existing record; where a cell says ACCEPTED on a create operation, an empty record may "
           "have been stored.</p>"]
    out.append(f"<h2>Writes that need no sign-in ({len(no_auth)})</h2>")
    for t, who in no_auth:
        out.append(f"<div class='finding'><code>{esc(t.name)}</code>: {esc(', '.join(who))} got "
                   f"<b>{t.cells[who[0]][1]}</b> <code>{esc(t.cells[who[0]][2])}</code></div>")
    if not no_auth:
        out.append("<p>None.</p>")
    out.append(f"<h2>To review ({len(review)})</h2><p class='sub'>These callers got past the permission check. That is "
               "correct when the role is meant to use the operation.</p>")
    for t, who, sensitive, split in review:
        marks = [m for m, on in (("sensitive-looking address", sensitive), ("another signed-in identity was refused", split),
                                 ("every identity got the same answer: may be a generic reply", _same_for_all(t, names))) if on]
        out.append(f"<div class='finding review'><code>{esc(t.name)}</code>: {esc(', '.join(who))}"
                   + (f" <small>({esc('; '.join(marks))})</small>" if marks else "") + "</div>")
    if not review:
        out.append("<p>None.</p>")
    out.append("<h2>Matrix</h2><div class='wrap'><table><thead><tr><th>Request</th>"
               + "".join(f"<th>{esc(n)}</th>" for n in names) + "</tr></thead><tbody>")
    for t in done:
        cells = "".join(f"<td class='{t.cells[n][0]}'>{t.cells[n][0]} {t.cells[n][1] or ''}<small>{esc(t.cells[n][2])}</small></td>"
                        for n in names)
        out.append(f"<tr><td class='req'><code>{esc(t.name)}</code></td>{cells}</tr>")
    out.append("</tbody></table></div><p class='legend'>" + " ".join(
        f"<span class='{k}'>{k}</span> {esc(v)}<br>" for k, v in LEGEND) + "</p>")
    skipped = [t for t in targets if t.skip]
    if skipped:
        out.append("<h2>Left out</h2><ul>" + "".join(f"<li><code>{esc(t.name)}</code>: {esc(t.skip)}</li>"
                                                     for t in skipped) + "</ul>")
    out.append("</main></body></html>")
    return "".join(out)
