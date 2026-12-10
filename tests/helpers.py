"""Build small synthetic HAR files for unit tests. All values are made up."""

from __future__ import annotations

import copy


def entry(method="GET", url="https://shop.example.test/", status=200, body="", mime="text/html",
          req_headers=None, resp_headers=None, post=None, post_mime="application/x-www-form-urlencoded",
          rtype="Document", encoding=None):
    e = {
        "_resourceType": rtype,
        "startedDateTime": "2026-12-01T00:00:00.000Z",
        "time": 1,
        "request": {"method": method, "url": url, "httpVersion": "http/1.1",
                    "headers": [{"name": k, "value": v} for k, v in (req_headers or {}).items()],
                    "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": status, "statusText": "OK" if status == 200 else "", "httpVersion": "http/1.1",
                     "headers": [{"name": k, "value": v} for k, v in (resp_headers or {"Content-Type": mime}).items()],
                     "cookies": [], "content": {"size": len(body), "mimeType": mime, "text": body},
                     "redirectURL": "", "headersSize": -1, "bodySize": -1},
        "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0},
    }
    if encoding:
        e["response"]["content"]["encoding"] = encoding
    if post is not None:
        e["request"]["postData"] = {"mimeType": post_mime, "text": post}
    if rtype is None:
        del e["_resourceType"]
    return e


def har(*entries):
    es = [copy.deepcopy(e) for e in entries]
    for i, e in enumerate(es):
        e["_index"] = i
    return {"log": {"version": "1.2", "creator": {"name": "test", "version": "0"}, "pages": [], "entries": es}}


def strict_expectation(values, on_tape):
    """#90's agent rule, written out for a test: of the agent's values not on the tape, the proper prefixes of a value
    on the tape fold, and the rest are off-script."""
    from urllib.parse import unquote  # noqa: F401  (kept with the helper for callers comparing URL values)
    on = set(on_tape)
    off = [v for v in values if v not in on]
    folded = {v for v in off if any(t != v and t.startswith(v) for t in on)}
    return folded, set(off) - folded


def vals(items):
    from urllib.parse import unquote
    return [unquote(x["url"].rsplit("=", 1)[1]) for x in items]


def set_start_url(folder, url: str):
    """Point a recorded tape's sidecar at a start URL and reseal it with the tape's key, as `record --start-url`
    would have written it: since A7.5 the sidecar's start_url is sealed, so a bare edit breaks the seal."""
    import json
    import os

    from trumanflow.values import find_key, seal
    side_p, har_p = os.path.join(str(folder), "trumanflow.json"), os.path.join(str(folder), "tape.har")
    with open(side_p, encoding="utf-8") as f:
        side = json.load(f)
    with open(har_p, encoding="utf-8") as f:
        h = json.load(f)
    side["start_url"] = url
    key, why = find_key(side["tape_id"], None)
    assert key is not None, why
    seal(key, h, side)
    with open(side_p, "w", encoding="utf-8") as f:
        json.dump(side, f)
    with open(har_p, "w", encoding="utf-8") as f:
        json.dump(h, f)
