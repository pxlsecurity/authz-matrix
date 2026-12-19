"""Decide how close two responses are. JSON is compared by its values, other content by its words."""

import json
import re

_WORD = re.compile(r"[A-Za-z0-9_@.\-]{2,}")


def _leaves(node, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}")
    elif isinstance(node, list):
        for value in node:
            yield from _leaves(value, f"{path}[]")
    else:
        yield (path, json.dumps(node, sort_keys=True))


def _as_json(text):
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped)
    except ValueError:
        return None


def _jaccard(a, b):
    if not a and not b:
        return 1.0
    return len(a & b) / float(len(a | b))


def similarity(text_a, text_b):
    """Return 0.0 .. 1.0. 1.0 means the two bodies carry the same data."""
    if text_a == text_b:
        return 1.0
    json_a, json_b = _as_json(text_a), _as_json(text_b)
    if json_a is not None and json_b is not None:
        return _jaccard(set(_leaves(json_a)), set(_leaves(json_b)))
    return _jaccard(set(_WORD.findall(text_a)), set(_WORD.findall(text_b)))


def shared_values(text_a, text_b, limit=5):
    """A few data values present in both bodies, as short proof for the report."""
    json_a, json_b = _as_json(text_a), _as_json(text_b)
    if json_a is None or json_b is None:
        return []
    common = set(_leaves(json_a)) & set(_leaves(json_b))
    picked = sorted((p.lstrip("."), v) for p, v in common if len(v) > 4 and v not in ("null", "true", "false"))
    return [f"{path} = {value[:60]}" for path, value in picked[:limit]]


# Keys that describe the answer rather than hold a user's data.
STATUS_KEYS = {"status", "ok", "success", "error", "errors", "message", "msg", "code", "count", "total", "page",
               "pages", "limit", "offset", "size", "result", "state", "type", "version"}
_GENERIC_TEXT = re.compile(r"^[A-Za-z][A-Za-z .!-]{0,30}$")


def holds_no_data(text):
    """True when an answer carries nothing that could belong to a user: an empty list, {"ok": true}, a bare status.
    A single real value, such as {"iban": "..."} or a bare token, is data (report, 19 Dec 2026)."""
    parsed = _as_json(text)
    if parsed is None:
        stripped = text.strip()
        return not stripped or bool(_GENERIC_TEXT.match(stripped))
    if not isinstance(parsed, (dict, list)):
        return json.dumps(parsed) in ("null", "true", "false", '""')
    for path, value in _leaves(parsed):
        key = path.rsplit(".", 1)[-1].replace("[]", "").lower()
        if value in ("null", "true", "false", '""') or key in STATUS_KEYS:
            continue
        return False
    return True
