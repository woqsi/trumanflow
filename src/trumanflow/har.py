"""Turn the logger's network.jsonl into a standard HAR 1.2 file.

Extra per-entry fields start with an underscore, as the HAR spec allows (Chrome DevTools does the same):
_resourceType, _initiator, _requestId, _sid, _fromCache, _webSocketMessages, ...
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import time

from . import __version__


def _headers(h):
    out = []
    for k, v in (h or {}).items():
        for part in str(v).split("\n"):
            out.append({"name": k, "value": part})
    return out


def _set_cookies(headers):
    out = []
    for k, v in (headers or {}).items():
        if k.lower() == "set-cookie":
            for line in str(v).split("\n"):
                name, _, rest = line.partition("=")
                out.append({"name": name.strip(), "value": rest.split(";", 1)[0]})
    return out


def _iso(epoch):
    # Microseconds: two awaited requests to a fast local endpoint can start under 1 ms apart, and `order` must
    # still see which came first (QA r3 item 3).
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _query(url):
    from urllib.parse import parse_qsl, urlsplit
    return [{"name": k, "value": v} for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def _empty_response():
    return {"status": 0, "statusText": "", "httpVersion": "", "headers": [], "cookies": [],
            "content": {"size": 0, "mimeType": ""}, "redirectURL": "", "headersSize": -1, "bodySize": -1}


def build_har(jsonl_path: str) -> dict:
    entries, ws_entries = [], {}
    open_reqs = {}  # (sid, requestId) -> entry
    extra_req: dict = {}
    extra_resp: dict = {}
    bodies, posts = {}, {}
    pages = {}

    def new_entry(p, sid):
        r = p["request"]
        url = r.get("url", "") + r.get("urlFragment", "")
        e = {
            "_sid": sid, "_requestId": p["requestId"], "_t0": p.get("timestamp", 0),
            "_resourceType": p.get("type"), "_initiator": (p.get("initiator") or {}).get("type"),
            "_frameId": p.get("frameId"),
            "startedDateTime": _iso(p.get("wallTime", time.time())),
            "time": 0,
            "request": {"method": r.get("method"), "url": url, "httpVersion": "", "headers": _headers(r.get("headers")),
                        "queryString": _query(url), "cookies": [], "headersSize": -1, "bodySize": 0},
            "response": _empty_response(),
            "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
        }
        if "postData" in r:
            ct = next((v for k, v in (r.get("headers") or {}).items() if k.lower() == "content-type"), "")
            e["request"]["postData"] = {"mimeType": ct, "text": r["postData"]}
        elif r.get("hasPostData"):
            e["request"]["_hasPostData"] = True  # resolved below: read later, or marked unread
        return e

    def set_response(e, resp):
        e["response"].update({
            "status": resp.get("status", 0), "statusText": resp.get("statusText", ""),
            "httpVersion": resp.get("protocol", ""), "headers": _headers(resp.get("headers")),
        })
        e["response"]["content"]["mimeType"] = resp.get("mimeType", "")
        e["request"]["httpVersion"] = resp.get("protocol", "")
        e["_fromCache"] = bool(resp.get("fromDiskCache") or resp.get("fromServiceWorker") or resp.get("fromPrefetchCache"))

    def close(e, ts):
        if ts and e["_t0"]:
            e["time"] = max(0, (ts - e["_t0"]) * 1000)
            e["timings"]["wait"] = e["time"]
        entries.append(e)

    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            m, p, sid = rec.get("method"), rec.get("params") or {}, rec.get("sid")
            if rec["kind"] == "body":
                bodies[(sid, rec["requestId"])] = rec
                continue
            if rec["kind"] == "postData":
                posts[(sid, rec["requestId"])] = rec
                continue
            if rec["kind"] != "event" or not m:
                continue
            if m == "Page.frameNavigated" and not (p.get("frame") or {}).get("parentId"):
                fr = p["frame"]
                pages.setdefault(fr.get("loaderId"), {"startedDateTime": rec["ts"], "id": fr.get("loaderId"),
                                                      "title": fr.get("url", ""), "pageTimings": {}})
            if not m.startswith("Network."):
                continue
            key = (sid, p.get("requestId"))
            if m == "Network.requestWillBeSent":
                if key in open_reqs and p.get("redirectResponse"):
                    prev = open_reqs.pop(key)
                    set_response(prev, p["redirectResponse"])
                    prev["response"]["redirectURL"] = p["request"]["url"]
                    close(prev, p.get("timestamp"))
                elif key in open_reqs:
                    close(open_reqs.pop(key), p.get("timestamp"))
                open_reqs[key] = new_entry(p, sid)
            elif m == "Network.requestWillBeSentExtraInfo":
                extra_req.setdefault(key, []).append(p)
            elif m == "Network.responseReceivedExtraInfo":
                extra_resp.setdefault(key, []).append(p)
            elif m == "Network.responseReceived" and key in open_reqs:
                set_response(open_reqs[key], p.get("response", {}))
            elif m in ("Network.loadingFinished", "Network.loadingFailed") and key in open_reqs:
                e = open_reqs.pop(key)
                if m == "Network.loadingFailed":
                    e["response"]["_error"] = p.get("errorText")
                    e["_canceled"] = p.get("canceled")
                    e["_blockedReason"] = p.get("blockedReason")
                else:
                    e["response"]["_transferSize"] = p.get("encodedDataLength")
                close(e, p.get("timestamp"))
            elif m == "Network.webSocketCreated":
                ws_entries[key] = {"_sid": sid, "_requestId": p["requestId"], "_t0": 0, "_resourceType": "WebSocket",
                                   "startedDateTime": _iso(rec["t"]), "time": 0,
                                   "request": {"method": "GET", "url": p.get("url"), "httpVersion": "", "headers": [],
                                               "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
                                   "response": _empty_response(), "cache": {},
                                   "timings": {"send": 0, "wait": 0, "receive": 0}, "_webSocketMessages": []}
            elif m == "Network.webSocketWillSendHandshakeRequest" and key in ws_entries:
                ws_entries[key]["request"]["headers"] = _headers(p.get("request", {}).get("headers"))
            elif m == "Network.webSocketHandshakeResponseReceived" and key in ws_entries:
                r = p.get("response", {})
                ws_entries[key]["response"].update({"status": r.get("status", 0), "statusText": r.get("statusText", ""),
                                                    "headers": _headers(r.get("headers"))})
            elif m in ("Network.webSocketFrameSent", "Network.webSocketFrameReceived") and key in ws_entries:
                fr = p.get("response", {})
                ws_entries[key]["_webSocketMessages"].append({
                    "type": "send" if m.endswith("Sent") else "receive", "time": p.get("timestamp"),
                    "opcode": fr.get("opcode"), "data": fr.get("payloadData")})

    for e in open_reqs.values():  # still in flight when recording stopped
        e["response"]["_error"] = "unfinished"
        entries.append(e)
    entries.extend(ws_entries.values())

    # Raw wire headers (with Cookie / Set-Cookie) come in the ExtraInfo events, one per redirect hop, in order.
    hops: dict = {}
    for e in sorted(entries, key=lambda x: x["startedDateTime"]):
        hops.setdefault((e["_sid"], e["_requestId"]), []).append(e)
    for key, es in hops.items():
        for e, x in zip(es, extra_req.get(key, [])):
            if x.get("headers"):
                e["request"]["headers"] = _headers(x["headers"])
                e["request"]["cookies"] = [{"name": c["cookie"]["name"], "value": c["cookie"]["value"]}
                                           for c in x.get("associatedCookies", []) if not c.get("blockedReasons")]
        for e, x in zip(es, extra_resp.get(key, [])):
            if x.get("headers"):
                e["response"]["headers"] = _headers(x["headers"])
                e["response"]["cookies"] = _set_cookies(x["headers"])

    for e in entries:
        key = (e["_sid"], e["_requestId"])
        had_body = e["request"].pop("_hasPostData", False)
        if key in posts and "postData" not in e["request"]:
            pd = posts[key]
            if not pd.get("error"):
                text = pd.get("postData", "")
                ct = next((h["value"] for h in e["request"]["headers"] if h["name"].lower() == "content-type"), "")
                if pd.get("base64Encoded"):
                    try:
                        text = base64.b64decode(text).decode("utf-8")
                    except Exception:  # noqa: BLE001
                        e["request"]["postData"] = {"mimeType": ct, "text": text, "_encoding": "base64"}
                        text = None
                if text is not None:
                    e["request"]["postData"] = {"mimeType": ct, "text": text}
        if had_body and "postData" not in e["request"]:
            e["_tfBodyUnread"] = True  # Chrome said it had a body but couldn't give it (a file or Blob upload)
        if e["response"].get("redirectURL") == "" and key in bodies:
            b = bodies[key]
            if "error" in b:
                e["response"]["content"]["_error"] = b["error"]
            else:
                body = b.get("body", "")
                e["response"]["content"]["text"] = body
                if b.get("base64Encoded"):
                    e["response"]["content"]["encoding"] = "base64"
                    e["response"]["content"]["size"] = len(base64.b64decode(body))
                else:
                    e["response"]["content"]["size"] = len(body.encode("utf-8"))
        t0 = e.pop("_t0", None)
        if t0:
            e["_tfStart"] = t0  # Chrome's monotonic request time (s): orders requests regardless of the wall clock

    entries = [e for e in entries if e["request"]["url"].startswith(("http://", "https://", "ws://", "wss://"))]
    entries.sort(key=lambda e: e["startedDateTime"])
    for i, e in enumerate(entries):
        e["_index"] = i
    return {"log": {"version": "1.2", "creator": {"name": "trumanflow", "version": __version__},
                    "pages": list(pages.values()), "entries": entries}}


def fill_bodies(har: dict, recovered: dict[str, bytes]) -> int:
    """Put bodies recovered from NetLog into entries whose body the logger could not fetch."""
    n = 0
    for e in har["log"]["entries"]:
        c = e["response"]["content"]
        if "text" in c or e["response"].get("redirectURL"):
            continue
        data = recovered.get(e["request"]["url"])
        if data is None:
            continue
        try:
            c["text"] = data.decode("utf-8")
        except UnicodeDecodeError:
            c["text"] = base64.b64encode(data).decode("ascii")
            c["encoding"] = "base64"
        c["size"] = len(data)
        c.pop("_error", None)
        c["_recoveredFrom"] = "netlog"
        n += 1
    return n


def load_har(path: str) -> dict:
    """Read a HAR and check its shape, so a broken file is a plain input error (exit 2), never a crash."""
    with open(path, encoding="utf-8") as f:
        try:
            har = json.load(f)
        except RecursionError:  # nested thousands deep: an input error, not a crash (Review S4)
            raise ValueError(f"{path}: nested too deeply to read") from None
    return check_har(har, path)


def _rel_ok(r) -> bool:
    return isinstance(r, dict) and all(isinstance(k, str) and v in ("t", "c") for k, v in r.items())


def _index_ok(i) -> bool:
    return isinstance(i, int) and not isinstance(i, bool) and i >= 0


def _chain_mark_shape(ch) -> bool:
    """A chain mark's shape (A6.5c, AC 20: anything else is an input error). Whether a well-formed mark is genuine is
    the seal's question (A7.1): {"links": [[i, {param: "t"|"c"}], ...]}, or the round-6 {"prev": i, "rel": {...}}."""
    if not isinstance(ch, dict):
        return False
    if "links" in ch:
        return isinstance(ch["links"], list) and all(isinstance(x, list) and len(x) == 2 and _index_ok(x[0])
                                                     and _rel_ok(x[1]) for x in ch["links"])
    return _index_ok(ch.get("prev")) and _rel_ok(ch.get("rel"))


def _headers_ok(h) -> bool:
    return isinstance(h, list) and all(isinstance(x, dict) and isinstance(x.get("name", ""), str)
                                       and isinstance(x.get("value", ""), str) for x in h)


def check_har(har, path: str = "the HAR") -> dict:
    if not isinstance(har, dict) or not isinstance(har.get("log"), dict) or "entries" not in har["log"]:
        raise ValueError(f"{path} is not a HAR file (no log.entries)")
    entries = har["log"]["entries"]
    if not isinstance(entries, list):
        raise ValueError(f"{path}: log.entries is not a list")
    for i, e in enumerate(entries):
        where = f"{path}: entry {i}"
        if not isinstance(e, dict):
            raise ValueError(f"{where} is not an object")
        req, resp = e.get("request"), e.get("response")
        if not isinstance(req, dict) or not isinstance(req.get("url"), str) or not isinstance(req.get("method"), str):
            raise ValueError(f"{where} has no request method and URL (both text)")
        if not isinstance(resp, dict):
            raise ValueError(f"{where} ({req['method']} {req['url'][:80]}) has no response")
        resp.setdefault("status", 0)
        resp.setdefault("headers", [])
        resp.setdefault("content", {})
        if isinstance(resp["status"], bool) or not isinstance(resp["status"], int):
            raise ValueError(f"{where}: response status is not a number")
        for side, obj in (("request", req), ("response", resp)):
            if "headers" in obj and not _headers_ok(obj["headers"]):
                raise ValueError(f"{where}: {side} headers are not a list of name/value pairs")
            cookies = obj.get("cookies", [])
            if not (isinstance(cookies, list) and all(isinstance(c, dict) for c in cookies)):
                raise ValueError(f"{where}: {side} cookies are not a list")
        if "queryString" in req and not (isinstance(req["queryString"], list)
                                         and all(isinstance(q, dict) for q in req["queryString"])):
            raise ValueError(f"{where}: request queryString is not a list")
        post = req.get("postData")
        if post is not None and (not isinstance(post, dict) or not isinstance(post.get("text", ""), (str, type(None)))):
            raise ValueError(f"{where}: request postData is not an object with text")
        if post is not None and "params" in post and not (isinstance(post["params"], list) and all(
                isinstance(x, dict) and isinstance(x.get("name", ""), str) for x in post["params"])):
            raise ValueError(f"{where}: request postData.params is not a list of name/value pairs")
        if "startedDateTime" in e and not isinstance(e["startedDateTime"], str):
            raise ValueError(f"{where}: startedDateTime is not text")
        if "time" in e and (isinstance(e["time"], bool) or not isinstance(e["time"], (int, float, type(None)))):
            raise ValueError(f"{where}: time is not a number")
        if "_index" in e and not (isinstance(e["_index"], int) and not isinstance(e["_index"], bool)):
            raise ValueError(f"{where}: _index is not a whole number")
        if "_tfChain" in e and e["_tfChain"] is not None and not _chain_mark_shape(e["_tfChain"]):
            raise ValueError(f"{where}: _tfChain isn't a chain mark: redact the original HAR again")
        ws = e.get("_webSocketMessages")
        if ws is not None and not (isinstance(ws, list) and all(isinstance(m, dict) for m in ws)):
            raise ValueError(f"{where}: _webSocketMessages is not a list of messages")
        c = resp["content"]
        if not isinstance(c, dict) or not isinstance(c.get("text", ""), (str, type(None))):
            raise ValueError(f"{where}: response content is not an object with text")
        if c.get("encoding") == "base64" and c.get("text"):
            try:
                base64.b64decode(c["text"], validate=True)
            except ValueError:
                raise ValueError(f"{where}: response content says base64 but isn't") from None
        e.setdefault("_index", i)
    seen: dict[int, int] = {}
    for i, e in enumerate(entries):  # two entries with one _index would share a step and a seal digest (QA r8 N2)
        if e["_index"] in seen:
            raise ValueError(f"{path}: entries {seen[e['_index']]} and {i} share _index {e['_index']}; give every "
                             "entry its own _index (or remove them all) and redact again")
        seen[e["_index"]] = i
    return har


def body_bytes(content: dict) -> bytes:
    text = content.get("text")
    if text is None:
        return b""
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text)
        except Exception:  # noqa: BLE001
            return b""
    return text.encode("utf-8")
