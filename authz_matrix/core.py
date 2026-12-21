"""Load the configuration, replay each request as every identity, and give each answer a verdict."""

import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote_plus, urljoin, urlsplit, urlunsplit

from . import __version__
from .compare import owner_identifiers_in, containment, holds_no_data, shared_values, similarity
from .httpc import Client

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Sign-in headers. One list, so the importers, the replay and the evidence redaction cannot drift apart.
IDENTITY_HEADERS = ("authorization", "cookie", "x-api-key", "x-csrf-token", "x-xsrf-token", "x-auth-token")
STRIP_HEADERS = set(IDENTITY_HEADERS) | {"host", "content-length", "connection", "accept-encoding"}
# Any header whose name looks like a sign-in value is treated as one, not only the list above (report, 19 Dec
# 2026: X-Session-Token, Api-Key, X-CSRFToken). Skipping a harmless header costs less than leaking a token.
SIGN_IN_NAME = re.compile(r"auth|token|session|api[-_]?key|apikey|csrf|xsrf|secret|passw|cookie|credential|jwt|"
                          r"signature|bearer", re.I)


def is_sign_in_header(name):
    name = str(name).lower()
    return name in IDENTITY_HEADERS or bool(SIGN_IN_NAME.search(name))


# Query, form, JSON and path parameters that carry a sign-in value (report by Mehmet: ?access_token= and a
# refresh_token in the body survived import and were replayed as every identity). Exact names, plus any name that
# contains one of the unmistakable words.
SECRET_PARAM_NAMES = {"access_token", "id_token", "refresh_token", "token", "auth", "apikey", "api_key", "key",
                      "session", "sessionid", "session_id", "sid", "jwt", "code", "password", "passwd", "pwd",
                      "client_secret", "secret", "signature", "sig", "jsessionid", "phpsessid", "aspsessionid",
                      "auth_token", "authtoken", "bearer", "otp", "pin", "ticket", "nonce", "csrf", "xsrf"}
SECRET_PARAM_WORD = re.compile(r"token|secret|passw|api[-_]?key|session|jwt|signature|credential|csrf|xsrf", re.I)
# What a moved value is replaced by in a stored request. The replay puts in the calling identity's own value, or
# leaves the parameter out when that identity has none: never another identity's value.
SECRET_REF = re.compile(r"\{\{secret:([A-Za-z0-9_.\-]+)\}\}")


def is_secret_param(name):
    name = unquote_plus(str(name)).strip().lower()
    return name in SECRET_PARAM_NAMES or bool(SECRET_PARAM_WORD.search(name))


def secret_name(name):
    """A parameter name as it appears in a placeholder and in an identity's 'secrets'."""
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", unquote_plus(str(name)).strip())


def secret_ref(name):
    return "{{secret:" + secret_name(name) + "}}"


def _fill_pieces(text, separator, identity):
    """name={{secret:x}} pieces get this identity's value, or are left out when it has none."""
    out = []
    for piece in text.split(separator):
        match = SECRET_REF.search(piece)
        if not match:
            out.append(piece)
            continue
        value = (identity.secrets if identity else {}).get(match.group(1))
        if value is None:
            continue
        out.append(SECRET_REF.sub(lambda m: str((identity.secrets or {}).get(m.group(1), "")), piece))
    return separator.join(out)


def fill_secrets(url, body, identity):
    """The request as `identity` sends it: placeholders replaced by its own values, or the parameter removed."""
    if SECRET_REF.search(url):
        parts = urlsplit(url)
        path = "/".join(_fill_pieces(segment, ";", identity) for segment in parts.path.split("/"))
        url = urlunsplit((parts.scheme, parts.netloc, path, _fill_pieces(parts.query, "&", identity), parts.fragment))
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    if isinstance(body, str) and SECRET_REF.search(body):
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            for key, value in list(parsed.items()):
                match = SECRET_REF.fullmatch(value) if isinstance(value, str) else None
                if match:
                    own = (identity.secrets if identity else {}).get(match.group(1))
                    if own is None:
                        del parsed[key]
                    else:
                        parsed[key] = own
            body = json.dumps(parsed)
        else:
            body = _fill_pieces(body, "&", identity)
        body = SECRET_REF.sub("", body)                  # anything left over carries no value at all
    return SECRET_REF.sub("", url), body


def strips(name, identity_names=()):
    """Header names never copied from a captured request: sign-in values, configured identity headers, transport."""
    name = str(name).lower()
    return name in STRIP_HEADERS or is_sign_in_header(name) or name in identity_names
LOGIN_HINT = re.compile(r"(login|signin|sign-in|sso|oauth|auth/realms|/authorize)", re.I)

# Verdicts, from worst to harmless.
SAME = "SAME"            # got the same data as the owner: a finding unless explicitly allowed
PARTIAL = "PARTIAL"      # got part of the owner's data: needs a human look
DIFFERENT = "DIFFERENT"  # 2xx with other content (often the caller's own data)
DENIED = "DENIED"        # refused, as it should be
ALLOWED = "ALLOWED"      # same data, and the configuration says this identity may have it
EMPTY = "EMPTY"          # same answer, but the owner's answer holds no data, so it proves nothing
ERROR = "ERROR"          # network error or 5xx
OWNER = "OWNER"          # the baseline answer


class ConfigError(Exception):
    pass


@dataclass
class Identity:
    name: str
    headers: dict = field(default_factory=dict)
    anonymous: bool = False
    # Where the sign-in headers were captured: (scheme, host, port) tuples. Empty for hand-written identities.
    origins: list = field(default_factory=list)
    # Send the sign-in headers to any scheme and port in scope (the operator chose this explicitly).
    allow_insecure: bool = False
    # Sign-in values that travel as query, form, JSON or path parameters: name -> value. Fill {{secret:name}}.
    secrets: dict = field(default_factory=dict)


@dataclass
class Cell:
    identity: str
    verdict: str
    status: int = 0
    length: int = 0
    similarity: float = 0.0
    note: str = ""
    proof: list = field(default_factory=list)


@dataclass
class Row:
    name: str
    method: str
    url: str
    owner: str
    cells: list = field(default_factory=list)
    note: str = ""

    def findings(self):
        return [c for c in self.cells if c.verdict in (SAME, PARTIAL)]


_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand(value):
    def repl(match):
        name = match.group(1)
        if name not in os.environ:
            raise ConfigError(f"environment variable {name} is not set (used in the configuration)")
        return os.environ[name]
    return _ENV.sub(repl, value) if isinstance(value, str) else value


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}")
    except ValueError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}")


def load_config(path, need_requests=True):
    cfg = load_json(path)
    base_dir = os.path.dirname(os.path.abspath(path))
    if not isinstance(cfg.get("identities"), dict) or not cfg["identities"]:
        raise ConfigError("the configuration needs an 'identities' object with at least one identity")
    identities = {}
    for name, spec in cfg["identities"].items():
        headers = {k: _expand(v) for k, v in (spec.get("headers") or {}).items()}
        secrets = {secret_name(k): str(_expand(v)) for k, v in (spec.get("secrets") or {}).items()}
        origins = []
        for text in spec.get("origins") or []:
            value = origin(str(text))
            if value[0] not in DEFAULT_PORTS or not value[1]:
                raise ConfigError(f"identity '{name}': origin '{text}' must look like https://host:port")
            origins.append(value)
        identities[name] = Identity(name=name, headers=headers, anonymous=not headers and not secrets,
                                    origins=origins, allow_insecure=spec.get("allow_insecure") is True,
                                    secrets=secrets)
    requests = cfg.get("requests")
    if isinstance(requests, str):
        requests = load_json(os.path.join(base_dir, requests))
    if requests is None and not need_requests:
        requests = []
    elif not isinstance(requests, list) or not requests:
        raise ConfigError("'requests' must be a list of requests or the name of a JSON file holding one")
    scope = [str(s).lower() for s in cfg.get("scope", [])]
    if not scope:
        raise ConfigError("'scope' is required: list the host, host:port or scheme://host[:port] values you are "
                          "authorised to test")
    for entry in scope:
        parse_scope_entry(entry)
    result = {
        "base_url": cfg.get("base_url", ""),
        "scope": scope,
        "rate": float(cfg.get("rate", 2.0)),
        "timeout": float(cfg.get("timeout", 20.0)),
        "threshold": float(cfg.get("same_threshold", 0.9)),
        "partial": float(cfg.get("partial_threshold", 0.5)),
        "denied_patterns": [re.compile(p, re.I) for p in cfg.get("denied_patterns", [])],
        "default_owner": cfg.get("default_owner"),
        "session_check": cfg.get("session_check"),
        "warnings": [],
        "identities": identities,
        "requests": requests,
        "allow_http_identities": cfg.get("allow_http_identities") is True,
    }
    result["plaintext_identities"] = not _uses_https(result)
    return result


DEFAULT_PORTS = {"http": 80, "https": 443}


def origin(url):
    """(scheme, host, effective port) of an address. Default ports are filled in, so https://h and https://h:443 agree."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    return scheme, (parts.hostname or "").lower(), port if port is not None else DEFAULT_PORTS.get(scheme)


def origin_text(value):
    scheme, host, port = value
    host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host}:{port}"


def parse_scope_entry(entry):
    """'host', 'host:port' or 'scheme://host[:port]' as (scheme or None, host, port or None).
    A scheme without a port pins that scheme's default port."""
    text = str(entry).strip().lower()
    has_scheme = "://" in text
    if has_scheme and not re.match(r"^https?://", text):
        raise ConfigError(f"scope entry '{entry}': only http:// and https:// are supported")
    parts = urlsplit(text if has_scheme else "//" + text)
    try:
        port = parts.port
    except ValueError:
        raise ConfigError(f"scope entry '{entry}' has an invalid port")
    if not parts.hostname or parts.path not in ("", "/") or parts.query or parts.username:
        raise ConfigError(f"scope entry '{entry}' must be host, host:port or scheme://host[:port]")
    scheme = parts.scheme if has_scheme else None
    if scheme and port is None:
        port = DEFAULT_PORTS[scheme]
    return scheme, parts.hostname, port


def in_scope(url, scope):
    """True when the address matches a scope entry on host, and on scheme and port where the entry names them."""
    scheme, host, port = origin(url)
    if scheme not in DEFAULT_PORTS or not host:
        return False
    for entry in scope:
        try:
            want_scheme, want_host, want_port = parse_scope_entry(entry)
        except ConfigError:
            continue
        if want_host == host and want_scheme in (None, scheme) and want_port in (None, port):
            return True
    return False


def _uses_https(cfg):
    """True when any configured address uses https: then plain http is not a lab and gets no sign-in headers."""
    addresses = [cfg.get("base_url") or ""] + [str(s) for s in cfg.get("scope", [])]
    addresses += [str(r.get("url") or "") for r in cfg.get("requests") or [] if isinstance(r, dict)]
    addresses.append(str((cfg.get("session_check") or {}).get("url") or ""))
    return any(a.strip().lower().startswith("https://") for a in addresses)


def identity_refusal(identity, url, cfg):
    """Why this identity's sign-in headers must not go to this address, or "".
    Headers captured over https never go over plain http or to another port (report: musehunt15). Without a recorded
    origin (a hand-written identity), plain http is allowed only when nothing in the configuration uses https."""
    if identity.anonymous or not (identity.headers or identity.secrets) or identity.allow_insecure or cfg.get("allow_http_identities"):
        return ""
    scheme, host, port = origin(url)
    if identity.origins:
        if (scheme, port) in {(s, p) for s, _, p in identity.origins}:
            return ""
        where = ", ".join(sorted({origin_text(o) for o in identity.origins}))
        return (f"the sign-in headers of '{identity.name}' were captured on {where}, not on {scheme}://{host}:{port}; "
                "set \"allow_insecure\": true on the identity to send them anyway")
    if scheme == "https":
        return ""
    if cfg.get("plaintext_identities", not _uses_https(cfg)):
        return ""
    return (f"'{identity.name}' would send its sign-in headers over plain http to {host}:{port} while the configuration "
            "uses https; set \"allow_http_identities\": true to allow it")


def _looks_denied(resp, patterns):
    if resp.status in (401, 403, 404, 405, 407):
        return f"HTTP {resp.status}"
    if 300 <= resp.status < 400:
        target = resp.headers.get("location", "")
        return f"redirect to {target[:80]}" if LOGIN_HINT.search(target) else None
    for pattern in patterns:
        if pattern.search(resp.text):
            return f"body matches /{pattern.pattern}/"
    return None


def _score(baseline, resp, cfg, allowed, floor):
    """(verdict, score, note) when the answer matches the owner's or contains the owner's data; None otherwise.
    Containment catches the owner's record inside a longer list, which similarity alone scores as different."""
    score = similarity(baseline.text, resp.text)
    held = containment(baseline.text, resp.text) if resp.text.strip() else 0.0
    note = f"contains {held:.0%} of the owner's data values" if held > score else ""
    best = max(score, held)
    if best >= floor:
        return (ALLOWED if allowed else SAME), best, note
    if best >= cfg["partial"]:
        return (ALLOWED if allowed else PARTIAL), best, note
    # At least two of the owner's distinctive values verbatim in the answer is a leak however much of the caller's
    # own data surrounds them (report, 19 Dec 2026).
    found = owner_identifiers_in(baseline.text, resp.text, limit=0) if resp.text.strip() else []
    if len(found) >= 2:
        return (ALLOWED if allowed else PARTIAL), max(best, cfg["partial"]), \
            f"contains {len(found)} of the owner's identifying values verbatim"
    return None


def _owner_data_in(baseline, resp, cfg, allowed, floor):
    """(verdict, score, note) when an answer carries the owner's data whatever its status; None otherwise."""
    if holds_no_data(baseline.text) or not resp.text.strip():
        return None
    return _score(baseline, resp, cfg, allowed, floor)


def classify(baseline, resp, cfg, allowed, floor):
    """Compare one answer with the owner's answer."""
    if resp.error:
        return ERROR, 0.0, resp.error
    if resp.status >= 500:
        return ERROR, 0.0, f"HTTP {resp.status}"
    reason = _looks_denied(resp, cfg["denied_patterns"])
    redirect = 300 <= resp.status < 400
    if redirect and not reason and 300 <= baseline.status < 400 \
            and resp.headers.get("location") == baseline.headers.get("location"):
        return (ALLOWED if allowed else SAME), 1.0, "same redirect as the owner"
    if reason or redirect:
        # The body decides, not the status line: a 401/403/404 or a redirect to sign-in that still carries the
        # owner's record is a leak (report, 19 Dec 2026).
        leaked = _owner_data_in(baseline, resp, cfg, allowed, floor)
        if leaked:
            verdict, score, extra = leaked
            what = reason or f"redirect to {resp.headers.get('location', '')[:80]}"
            note = f"{what} but the body carries the owner's data"
            return verdict, score, f"{note} ({extra})" if extra else note
        if reason:
            return DENIED, 0.0, reason
        return DIFFERENT, 0.0, f"redirect to {resp.headers.get('location', '')[:80]}"
    matched = _score(baseline, resp, cfg, allowed, floor)
    if matched:
        return matched
    return DIFFERENT, similarity(baseline.text, resp.text), ""


OVERRIDE_HEADERS = ("x-http-method-override", "x-http-method", "x-method-override", "x-original-method")
# Fail safe, no parsing (reports, 19 Dec 2026): stripping comments or strings could be fooled by line-terminator
# spellings, so the word anywhere in the document counts. A read that mentions "mutation" is skipped too.
GRAPHQL_WRITE = re.compile(r"(?<![A-Za-z0-9_])(mutation|subscription)(?![A-Za-z0-9_])", re.I)
# Parameters that mark a GraphQL request even when no document is visible (persisted / stored operations).
GRAPHQL_MARKERS = {"operationname", "variables", "extensions", "documentid", "document_id", "doc_id", "docid",
                   "queryid", "query_id", "persistedqueryid", "persisted_query_id"}


def _graphql_writes(document):
    return isinstance(document, str) and bool(GRAPHQL_WRITE.search(document))


def _override_header(name):
    name = str(name).lower().replace("_", "-")
    return name in OVERRIDE_HEADERS or ("method" in name and "override" in name)


def _params(text):
    """Query or form parameters, split on & and ; alike (Rack and others accept both)."""
    return parse_qsl(str(text).replace(";", "&"), keep_blank_values=True)


def write_intent(method, url, headers=None, body=None):
    """Why a request can change data, or "". Looks past the literal method: overrides and GraphQL mutations.
    When in doubt it answers "write": a skipped read costs less than a replayed write."""
    if method not in SAFE_METHODS:
        return method
    for key, value in (headers or {}).items():
        if _override_header(key) and str(value).strip().upper() not in SAFE_METHODS:
            return f"{method} with {key}: {str(value).strip()[:20]}"
    params = _params(urlsplit(url).query)
    parsed = body
    if isinstance(body, str):
        try:
            parsed = json.loads(body.lstrip("\ufeff"))
        except ValueError:
            parsed = None
            if "=" in body:
                params += _params(body)
    items = [x for x in (parsed if isinstance(parsed, list) else [parsed]) if isinstance(x, dict)]
    for item in items:
        params += [(str(k), v if isinstance(v, str) else json.dumps(v)) for k, v in item.items()]
    documents = [body] if isinstance(body, str) and parsed is None else []
    graphql = "graphql" in urlsplit(url).path.lower()
    for key, value in params:
        key = key.lower()
        if key == "_method" and str(value).strip().upper() not in SAFE_METHODS:
            return f"{method} with _method={str(value).strip()[:20]}"
        if key == "query":
            documents.append(value)
        if key in GRAPHQL_MARKERS:
            graphql = True
    if any(_graphql_writes(d) for d in documents):
        return f"{method} carrying a GraphQL mutation"
    if graphql and not any(isinstance(d, str) and d.strip() for d in documents):
        return f"{method} with a GraphQL operation that is not visible (stored or persisted)"
    return ""


def identity_header_names(identities):
    return {str(h).lower() for ident in identities.values() for h in ident.headers}


def _headers_for(request_headers, identity, identities, url, cfg):
    """Captured headers minus anything that signs in, plus this identity's own sign-in headers.
    `identities` is required on purpose: every configured identity's header names are stripped (report, 19 Dec 2026).
    The sign-in headers are left off when identity_refusal() objects to the address (report: musehunt15); callers
    check first and skip such requests, this is the last line."""
    names = identity_header_names(identities)
    headers = {k: v for k, v in (request_headers or {}).items() if not strips(k, names)}
    headers.setdefault("User-Agent", "authz-matrix/" + __version__)
    if not identity_refusal(identity, url, cfg):
        headers.update(identity.headers)
    return headers


def refusals(identities, url, cfg, names=None):
    """Reasons why some identities' sign-in headers may not go to this address."""
    return [r for r in (identity_refusal(identities[n], url, cfg) for n in (names or identities)) if r]


def run(cfg, client=None, allow_writes=False, only=None, progress=None, keep=None):
    """Replay every request. `keep(row, identity, response)` receives raw answers for evidence."""
    client = client or Client(rate=cfg["rate"], timeout=cfg["timeout"])
    identities = cfg["identities"]
    rows = []
    for index, spec in enumerate(cfg["requests"], 1):
        method = spec.get("method", "GET").upper()
        url = spec.get("url") or urljoin(cfg["base_url"], spec.get("path", ""))
        name = spec.get("name") or f"{method} {urlsplit(url).path or '/'}"
        owner = spec.get("owner") or cfg["default_owner"]
        row = Row(name=name, method=method, url=url, owner=owner or "")
        rows.append(row)
        if only and not any(token in name or token in url for token in only):
            row.note = "not selected"
            continue
        if not in_scope(url, cfg["scope"]):
            row.note = "out of scope: not sent"
            continue
        if owner not in identities:
            row.note = f"owner '{owner}' is not a configured identity"
            continue
        blocked = refusals(identities, url, cfg)
        if blocked:
            row.note = "not sent: " + "; ".join(blocked)
            continue
        body = spec.get("body")
        writes = write_intent(method, url, spec.get("headers"), body)
        if writes and not allow_writes:
            row.note = f"{writes} skipped: run with --allow-writes to replay requests that can change data"
            continue
        if isinstance(body, (dict, list)):
            body = json.dumps(body)

        def send(ident):
            identity = identities[ident]
            own_url, own_body = fill_secrets(url, body, None if identity_refusal(identity, url, cfg) else identity)
            return client.send(method, own_url, _headers_for(spec.get("headers"), identity, identities, url, cfg),
                               own_body)

        baseline = send(owner)
        if keep:
            keep(row, owner, baseline)
        if baseline.error or not (200 <= baseline.status < 400):
            row.note = f"owner did not get a usable answer ({baseline.error or 'HTTP ' + str(baseline.status)}): nothing to compare"
            row.cells.append(Cell(owner, ERROR, baseline.status, len(baseline.body), note=row.note))
            continue
        # Ask the owner twice on safe methods: pages that change by themselves lower the bar for "same".
        floor = cfg["threshold"]
        if not writes and 200 <= baseline.status < 300:
            again = send(owner)
            if not again.error and again.status == baseline.status:
                stable = similarity(baseline.text, again.text)
                if stable < 1.0:
                    floor = max(cfg["partial"] + 0.05, min(floor, stable - 0.05))
                    row.note = f"owner's own answers differ between calls (similarity {stable:.2f}); bar lowered to {floor:.2f}"
        row.cells.append(Cell(owner, OWNER, baseline.status, len(baseline.body), 1.0))
        allow = set(spec.get("allow", []))
        for ident in identities:
            if ident == owner:
                continue
            resp = send(ident)
            if keep:
                keep(row, ident, resp)
            verdict, score, note = classify(baseline, resp, cfg, ident in allow, floor)
            proof = shared_values(baseline.text, resp.text) if verdict in (SAME, PARTIAL) else []
            if verdict in (SAME, PARTIAL) and holds_no_data(baseline.text):
                verdict, proof = EMPTY, []
                note = "same answer, but the owner's answer holds no data (an empty list or a bare status)"
            row.cells.append(Cell(ident, verdict, resp.status, len(resp.body), score, note, proof))
        if progress:
            progress(index, len(cfg["requests"]), row)
    return rows


def check_sessions(cfg, client):
    """Call the configured session_check request as every signed-in identity. Returns the names that failed."""
    spec = cfg.get("session_check")
    if not spec:
        return []
    url = spec.get("url") or urljoin(cfg["base_url"], spec.get("path", ""))
    if not in_scope(url, cfg["scope"]):
        raise ConfigError("session_check points outside the scope")
    expect = re.compile(spec["expect"], re.S) if spec.get("expect") else None
    failed = []
    for identity in cfg["identities"].values():
        if identity.anonymous:
            continue
        refused = identity_refusal(identity, url, cfg)
        if refused:
            failed.append(f"{identity.name} (session check not sent: {refused})")
            continue
        own_url, _ = fill_secrets(url, None, identity)
        resp = client.send("GET", own_url, _headers_for(spec.get("headers"), identity, cfg["identities"], url, cfg))
        ok = not resp.error and 200 <= resp.status < 300 and (expect is None or expect.search(resp.text))
        if not ok:
            failed.append(f"{identity.name} ({resp.error or 'HTTP ' + str(resp.status)})")
    return failed


def refused_everywhere(rows, identities):
    """Signed-in identities that were refused on every request: usually an expired session, not good access control."""
    names = []
    for name, identity in identities.items():
        if identity.anonymous:
            continue
        cells = [c for row in rows for c in row.cells if c.identity == name and c.verdict != OWNER]
        if len(cells) >= 5 and all(c.verdict in (DENIED, ERROR) for c in cells):
            names.append(name)
    return names


def summarise(rows, identities):
    """Group findings so the report can lead with what matters."""
    findings = []
    for row in rows:
        hits = row.findings()
        if not hits:
            continue
        anonymous = [c for c in hits if identities[c.identity].anonymous]
        users = [c for c in hits if not identities[c.identity].anonymous]
        public_like = bool(anonymous) and len(hits) == len(identities) - 1 and all(c.verdict == SAME for c in hits)
        if anonymous:
            findings.append({"row": row, "kind": "no-auth", "cells": anonymous, "public_like": public_like,
                             "title": f"{row.name}: readable without signing in"})
        if users:
            findings.append({"row": row, "kind": "cross-user", "cells": users, "public_like": public_like,
                             "title": f"{row.name}: readable by other users"})
    return findings
