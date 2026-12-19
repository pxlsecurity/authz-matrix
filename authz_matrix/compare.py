"""Decide how close two responses are. JSON is compared by its values, other content by its words."""

import json
import re

_WORD = re.compile(r"[A-Za-z0-9_@.\-]{2,}")


def _leaves(node, path="", depth=0):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}", depth)
    elif isinstance(node, list):
        for value in node:
            yield from _leaves(value, f"{path}[]", depth)
    elif isinstance(node, str) and depth < 3 and node.strip()[:1] in ("{", "["):
        # JSON inside a JSON string ({"payload": "{...}"}) is opened up, so its values are compared one by one
        # instead of as one opaque string (report, 19 Dec 2026). Depth-capped.
        try:
            inner = json.loads(node)
        except ValueError:
            inner = None
        if isinstance(inner, (dict, list)):
            yield from _leaves(inner, f"{path}<json>", depth + 1)
        else:
            yield (path, json.dumps(node, sort_keys=True))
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
    """A few of A's data values that also appear in B, as short proof for the report. Values are matched wherever they
    sit, so the owner's record inside someone else's list still counts."""
    json_a, json_b = _as_json(text_a), _as_json(text_b)
    if json_a is None or json_b is None:
        theirs = set(_data_words(text_b))
        return sorted({w for w in _data_words(text_a) if w in theirs})[:limit]
    theirs = {v for _, v in _leaves(json_b)}
    picked = sorted({(p.lstrip("."), v) for p, v in _data_leaves(json_a) if v in theirs})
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
        key = _key_of(path)
        if value in ("null", "true", "false", '""') or key in STATUS_KEYS:
            continue
        return False
    return True


def _key_of(path):
    return path.rsplit(".", 1)[-1].replace("[]", "").lower()


def _data_leaves(parsed):
    """(path, value) leaves that hold a user's data: no status-like keys, no null/true/false/"", nothing tiny."""
    for path, value in _leaves(parsed):
        if value in ("null", "true", "false", '""') or _key_of(path) in STATUS_KEYS:
            continue
        if len(value.strip('"')) <= 4:  # "EUR", "en", 12, 4711: too generic to prove anything on their own
            continue
        yield path, value


def _data_words(text):
    """Identifier-like words of a non-JSON body (they carry a digit or an @): e-mails, IBANs, ids, phone numbers."""
    return [w for w in _WORD.findall(text) if len(w) > 4 and any(c.isdigit() or c == "@" for c in w)]


_IDENTIFIER = re.compile(r"(?=.*[0-9@]).{8,}")


def owner_identifiers_in(text_a, text_b, limit=5):
    """Distinctive owner values (8+ characters with a digit or @: IBANs, e-mails, account numbers, tokens) found
    verbatim in B. Shares can be diluted in both directions, presence cannot (report, 19 Dec 2026)."""
    json_a, json_b = _as_json(text_a), _as_json(text_b)
    if json_a is not None and json_b is not None:
        mine = {v.strip('"') for _, v in _data_leaves(json_a)}
        theirs = {v.strip('"') for _, v in _leaves(json_b)}
    else:
        mine, theirs = set(_data_words(text_a)), set(_data_words(text_b))
    found = sorted(v for v in mine & theirs if _IDENTIFIER.fullmatch(v))
    return found[:limit] if limit else found


def containment(text_a, text_b):
    """Return 0.0 .. 1.0: the share of A's data values that appear anywhere in B (report, 19 Dec 2026).

    Similarity is symmetric, so the owner's single record inside a list of twenty records scores low. Containment asks
    the other question: is the owner's data in there? Values are compared, not paths, because the same record can sit
    at another place in the other answer (`.iban` against `.data[].iban`)."""
    json_a, json_b = _as_json(text_a), _as_json(text_b)
    if json_a is not None and json_b is not None:
        mine = {v for _, v in _data_leaves(json_a)}
        if not mine:
            return 0.0
        forward = len(mine & {v for _, v in _leaves(json_b)}) / float(len(mine))
        # The other direction too (report, 19 Dec 2026): a verbatim subset of the owner's list is all owner data even
        # though it is a small share of her answer. At least two data values, so one shared word is not a leak.
        theirs = {v for _, v in _data_leaves(json_b)}
        all_mine = {v for _, v in _leaves(json_a)}
        backward = len(theirs & all_mine) / float(len(theirs)) if len(theirs) >= 2 else 0.0
        return max(forward, backward)
    mine, theirs = set(_data_words(text_a)), set(_data_words(text_b))
    # Pages built from one template share asset names and other identifiers, so for non-JSON bodies only the
    # "much larger answer that includes mine" shape counts; equal-sized pages are left to similarity().
    if not mine or len(theirs) < 2 * len(mine):
        return 0.0
    return len(mine & theirs) / float(len(mine))
