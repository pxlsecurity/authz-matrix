"""Turn a browser HAR file or a Burp "save items" XML file into a request list."""

import base64
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit, urlunsplit

from .core import (in_scope, is_secret_param, is_sign_in_header, origin, origin_text, parse_scope_entry, secret_name,
                   secret_ref, strips)

STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|webm)$", re.I)


def _keep(url, scope, include_static):
    """Scope uses the same matcher as the replay: host, and scheme and port where the entry names them."""
    for entry in scope or ():
        parse_scope_entry(entry)   # a malformed entry is an error, not a silent mismatch
    if scope and not in_scope(url, scope):
        return False
    return include_static or not STATIC.search(urlsplit(url).path)


def _clean(headers):
    return {k: v for k, v in headers.items() if not strips(k) and not k.startswith(":")}


def _move_pieces(text, separator, found):
    """name=value pieces whose name looks like a sign-in value: the value goes to `found`, a placeholder stays."""
    out = []
    for piece in text.split(separator):
        name, sep, value = piece.partition("=")
        if sep and value and is_secret_param(name):
            found[secret_name(name)] = value
            piece = name + "=" + secret_ref(name)
        out.append(piece)
    return separator.join(out)


def move_secrets(url, body=None, found=None):
    """(url, body) with sign-in values in the query, ;path-parameters, a form body or a top-level JSON object replaced
    by {{secret:name}}, and the user:password@ part of the address removed (report by Mehmet). The values go into
    `found` (name -> value as captured), so they can be kept private like sign-in headers."""
    found = {} if found is None else found
    parts = urlsplit(url)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, netloc = netloc.rpartition("@")
        found["userinfo"] = userinfo
    path = "/".join(_move_pieces(segment, ";", found) if ";" in segment else segment
                    for segment in parts.path.split("/"))
    url = urlunsplit((parts.scheme, netloc, path, _move_pieces(parts.query, "&", found), parts.fragment))
    if isinstance(body, str) and body:
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            changed = False
            for key, value in parsed.items():
                if isinstance(value, str) and value and is_secret_param(key):
                    found[secret_name(key)] = value
                    parsed[key] = secret_ref(key)
                    changed = True
            if changed:
                body = json.dumps(parsed)
        elif parsed is None and "=" in body:
            body = _move_pieces(body, "&", found)
    return url, body


def _scrub(item, found):
    item["url"], body = move_secrets(item["url"], item.get("body"), found)
    if body:
        item["body"] = body
    return item


def _dedupe(items):
    seen, out = set(), []
    for item in items:
        key = (item["method"], item["url"], item.get("body") or "")
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def from_har(path, owner, scope=(), include_static=False, secrets=None):
    """`secrets`, when given, receives the sign-in values moved out of URLs and bodies (name -> value)."""
    secrets = {} if secrets is None else secrets
    with open(path, "r", encoding="utf-8") as handle:
        entries = json.load(handle)["log"]["entries"]
    items = []
    for entry in entries:
        req = entry["request"]
        if not _keep(req["url"], scope, include_static):
            continue
        item = {"method": req["method"].upper(), "url": req["url"], "owner": owner,
                "headers": _clean({h["name"]: h["value"] for h in req.get("headers", [])})}
        text = (req.get("postData") or {}).get("text")
        if text:
            item["body"] = text
        items.append(_scrub(item, secrets))
    return _dedupe(items)


def from_burp(path, owner, scope=(), include_static=False, secrets=None):
    secrets = {} if secrets is None else secrets
    items = []
    for node in ET.parse(path).getroot().iter("item"):
        url = node.findtext("url") or ""
        raw = node.find("request")
        if raw is None or not url or not _keep(url, scope, include_static):
            continue
        data = base64.b64decode(raw.text or "") if raw.get("base64") == "true" else (raw.text or "").encode()
        # Items saved without base64 lose their CR characters when the XML is read, so accept both line endings.
        parts = re.split(rb"\r?\n\r?\n", data, maxsplit=1)
        head, body = parts[0], (parts[1] if len(parts) > 1 else b"")
        lines = head.decode("utf-8", "replace").replace("\r\n", "\n").split("\n")
        headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
        item = {"method": lines[0].split(" ")[0].upper(), "url": url, "owner": owner, "headers": _clean(headers)}
        if body:
            item["body"] = body.decode("utf-8", "replace")
        items.append(_scrub(item, secrets))
    return _dedupe(items)


SESSION_PATH = re.compile(r"/(me|profile|whoami|session|account|userinfo|current[-_]?user|users/current)/?$", re.I)


def identity_from_har(path, scope=(), with_origins=False):
    """The sign-in headers a browser session used: the latest value of each, from in-scope requests.
    With `with_origins`, also the (scheme, host, port) of every request that carried them, so the replay can keep them
    on the scheme and port they were captured on (report: musehunt15). Only addresses are recorded, never values."""
    with open(path, "r", encoding="utf-8") as handle:
        entries = json.load(handle)["log"]["entries"]
    found, origins = {}, set()
    for entry in entries:
        req = entry["request"]
        if not _keep(req["url"], scope, True):
            continue
        if move_secrets(req["url"], (req.get("postData") or {}).get("text"), {}) != \
                (req["url"], (req.get("postData") or {}).get("text")):
            origins.add(origin(req["url"]))
        for header in req.get("headers", []):
            if is_sign_in_header(header["name"]) and header["value"]:
                found[header["name"].lower()] = (header["name"], header["value"])
                origins.add(origin(req["url"]))
    headers = {name: value for name, value in found.values()}
    return (headers, secure_origins(origins)) if with_origins else headers


def params_from_har(path, scope=()):
    """The sign-in values a session sent as parameters: the latest value of each name, from in-scope requests."""
    with open(path, "r", encoding="utf-8") as handle:
        entries = json.load(handle)["log"]["entries"]
    found = {}
    for entry in entries:
        req = entry["request"]
        if _keep(req["url"], scope, True):
            move_secrets(req["url"], (req.get("postData") or {}).get("text"), found)
    return found


def secure_origins(origins):
    """When any sign-in header came over https, plain-http sightings do not count as a place to send it: a value seen
    over https is never replayed over http, even if the capture also shows it over http."""
    origins = set(origins)
    if any(o[0] == "https" for o in origins):
        origins = {o for o in origins if o[0] == "https"}
    return sorted(origins)


def split_by_origin(items, origins):
    """Requests on a scheme and port where the sign-in headers were captured, and the others.
    With no https origin nothing is split off: an http-only capture is a lab."""
    if not any(o[0] == "https" for o in origins):
        return list(items), []
    allowed = {(s, p) for s, _, p in origins}
    kept, dropped = [], []
    for item in items:
        scheme, _, port = origin(item["url"])
        (kept if (scheme, port) in allowed else dropped).append(item)
    return kept, dropped


def describe_dropped(dropped, origins):
    plain = sum(1 for item in dropped if origin(item["url"])[0] == "http")
    where = ", ".join(sorted({origin_text(o) for o in origins}))
    return (f"{len(dropped)} request(s) use another scheme or port than the sign-in headers ({where}): "
            f"{plain} over plain http, {len(dropped) - plain} on another port")


def burp_sign_in_origins(path, scope=()):
    """(scheme, host, port) of the in-scope Burp items that carried sign-in headers."""
    origins = set()
    for node in ET.parse(path).getroot().iter("item"):
        url = node.findtext("url") or ""
        raw = node.find("request")
        if raw is None or not url or not _keep(url, scope, True):
            continue
        data = base64.b64decode(raw.text or "") if raw.get("base64") == "true" else (raw.text or "").encode()
        head = re.split(rb"\r?\n\r?\n", data, maxsplit=1)[0].decode("utf-8", "replace")
        if move_secrets(url)[0] != url:
            origins.add(origin(url))
        for line in head.replace("\r\n", "\n").split("\n")[1:]:
            name, sep, value = line.partition(": ")
            if sep and is_sign_in_header(name) and value.strip():
                origins.add(origin(url))
                break
    return secure_origins(origins)


def guess_session_check(requests):
    """A request that tells whether a session is alive, such as GET /api/me."""
    for item in requests:
        if item["method"] == "GET" and SESSION_PATH.search(urlsplit(item["url"]).path):
            return {"url": item["url"]}
    return None


def hosts_in_har(path):
    with open(path, "r", encoding="utf-8") as handle:
        entries = json.load(handle)["log"]["entries"]
    counts = {}
    for entry in entries:
        host = urlsplit(entry["request"]["url"]).netloc.lower()
        counts[host] = counts.get(host, 0) + 1
    return sorted(counts, key=counts.get, reverse=True)
