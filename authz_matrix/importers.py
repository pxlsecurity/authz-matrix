"""Turn a browser HAR file or a Burp "save items" XML file into a request list."""

import base64
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from .core import STRIP_HEADERS

STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|webm)$", re.I)


def _keep(url, scope, include_static):
    parts = urlsplit(url)
    if scope and (parts.hostname or "").lower() not in scope and parts.netloc.lower() not in scope:
        return False
    return include_static or not STATIC.search(parts.path)


def _clean(headers):
    return {k: v for k, v in headers.items() if k.lower() not in STRIP_HEADERS and not k.startswith(":")}


def _dedupe(items):
    seen, out = set(), []
    for item in items:
        key = (item["method"], item["url"], item.get("body") or "")
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def from_har(path, owner, scope=(), include_static=False):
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
        items.append(item)
    return _dedupe(items)


def from_burp(path, owner, scope=(), include_static=False):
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
        items.append(item)
    return _dedupe(items)


IDENTITY_HEADERS = ("authorization", "cookie", "x-api-key", "x-csrf-token", "x-xsrf-token", "x-auth-token")
SESSION_PATH = re.compile(r"/(me|profile|whoami|session|account|userinfo|current[-_]?user|users/current)/?$", re.I)


def identity_from_har(path, scope=()):
    """The sign-in headers a browser session used: the latest value of each, from in-scope requests."""
    with open(path, "r", encoding="utf-8") as handle:
        entries = json.load(handle)["log"]["entries"]
    found = {}
    for entry in entries:
        req = entry["request"]
        if not _keep(req["url"], scope, True):
            continue
        for header in req.get("headers", []):
            if header["name"].lower() in IDENTITY_HEADERS and header["value"]:
                found[header["name"].lower()] = (header["name"], header["value"])
    return {name: value for name, value in found.values()}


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
