"""Proof that nothing was silently missed: compare the CDP logger with Chrome's own NetLog.

Every request leg (each redirect hop counts) is keyed by (method, url without fragment). Every difference
either way gets a reason; anything without one is reported as UNEXPLAINED. Bodies the logger could not
fetch (page navigated away first, keepalive beacons) are recovered from NetLog's decoded bytes.
"""

from __future__ import annotations

import base64
import collections
import datetime as dt
import json
import re
from urllib.parse import parse_qsl, urlsplit

NON_NETWORK = ("data:", "blob:", "about:", "chrome:", "chrome-extension:", "chrome-untrusted:", "devtools:",
               "filesystem:")
NO_BODY_EXPECTED = ("Ping", "Preflight")
STREAMING = ("EventSource", "Media", "WebSocket")  # responses that stay open; an unfinished body is normal
BEACON = "unload beacon/keepalive: sent as its frame was leaving, after the frame's CDP session was gone"


def load_netlog(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        raw = f.read().rstrip()
    for attempt in (raw, raw.rstrip(",") + "]}"):
        try:
            return json.loads(attempt)
        except json.JSONDecodeError:
            pass
    cut = raw.rfind("},\n{")  # truncated mid-event
    return json.loads(raw[:cut + 1] + "]}")


def _key(method, url):
    return (method or "GET", re.sub(r"#.*$", "", url or ""))


def _origin(url):
    m = re.match(r"^(https?://[^/]+)", url or "")
    return m.group(1) if m else ""


def netlog_requests(d):
    c = d["constants"]
    et = {v: k for k, v in c["logEventTypes"].items()}
    only_cache = c.get("loadFlag", {}).get("ONLY_FROM_CACHE", 8)
    tick_offset = int(c.get("timeTickOffset", 0))
    reqs, body = [], collections.defaultdict(list)
    info: dict = collections.defaultdict(dict)  # source id -> request/response headers and upload size
    for e in d["events"]:
        name = et.get(e["type"]) or ""
        p = e.get("params", {}) or {}
        src = e["source"]["id"]
        if name == "URL_REQUEST_START_JOB" and e.get("phase") == 1:
            reqs.append({"method": p.get("method"), "url": p.get("url"), "initiator": p.get("initiator"),
                         "request_type": p.get("request_type"), "load_flags": p.get("load_flags", 0),
                         "cache_only": bool(p.get("load_flags", 0) & only_cache), "source": src,
                         "t": (int(e["time"]) + tick_offset) / 1000.0})
        elif name == "URL_REQUEST_JOB_FILTERED_BYTES_READ" and "bytes" in p:
            body[src].append(p["bytes"])
        elif name.endswith("SEND_REQUEST_HEADERS") and "headers" in p:  # HTTP/1.1, HTTP2_ and QUIC_ variants
            info[src]["request_headers"] = p["headers"]
        elif name == "HTTP_TRANSACTION_READ_RESPONSE_HEADERS" and "headers" in p:
            info[src]["response_headers"] = p["headers"]
        elif name == "UPLOAD_DATA_STREAM_INIT" and "total_size" in p:
            info[src]["upload_size"] = p["total_size"]
    return reqs, body, info


def _header_pairs(h) -> list[tuple[str, str]]:
    if isinstance(h, dict):
        return [(k, str(v)) for k, v in h.items()]
    out = []
    for line in h or []:
        k, sep, v = str(line).partition(": ")
        if sep:
            out.append((k, v))
        elif line.startswith(":") and ": " in line[1:]:
            k, _, v = line[1:].partition(": ")
            out.append((":" + k, v))
    return out


def netlog_entry(r: dict, info: dict, chunks: list[str]) -> dict:
    """A HAR entry for a request only NetLog saw. NetLog has no request body, only its size."""
    resp_lines = list(info.get("response_headers") or [])
    status, status_text, version = 0, "", ""
    if resp_lines and str(resp_lines[0]).startswith("HTTP/"):
        version, _, rest = str(resp_lines.pop(0)).partition(" ")
        code, _, status_text = rest.partition(" ")
        status = int(code) if code.isdigit() else 0
    resp_headers = _header_pairs(resp_lines)
    for k, v in resp_headers:
        if k == ":status" and v.split(" ")[0].isdigit():
            status, version = int(v.split(" ")[0]), "h2"
    data = b"".join(base64.b64decode(c) for c in chunks)
    mime = next((v for k, v in resp_headers if k.lower() == "content-type"), "")
    content: dict = {"size": len(data), "mimeType": mime}
    if data:
        try:
            content["text"] = data.decode("utf-8")
        except UnicodeDecodeError:
            content["text"], content["encoding"] = base64.b64encode(data).decode("ascii"), "base64"
    when = dt.datetime.fromtimestamp(r["t"], dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    url = r["url"]
    return {
        "_tfFrom": "netlog", "_initiator": r.get("initiator"),
        "startedDateTime": when, "time": 0,
        "request": {"method": r["method"], "url": url, "httpVersion": version,
                    "headers": [{"name": k, "value": v} for k, v in _header_pairs(info.get("request_headers"))],
                    "queryString": [{"name": k, "value": v}
                                    for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)],
                    "cookies": [], "headersSize": -1, "bodySize": int(info.get("upload_size") or 0)},
        "response": {"status": status, "statusText": status_text, "httpVersion": version,
                     "headers": [{"name": k, "value": v} for k, v in resp_headers], "cookies": [],
                     "content": content, "redirectURL": "", "headersSize": -1, "bodySize": len(data)},
        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0},
    }


def logger_requests(path):
    reqs, sessions, ev = [], {}, collections.defaultdict(set)
    body_err, body_ok, ws = {}, set(), []
    target_url, sess_target, left = {}, {}, collections.defaultdict(list)
    report_eps = set()
    status: dict = {}
    frame_url: dict = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            m, p, sid = r.get("method"), r.get("params") or {}, r.get("sid")
            if m == "Page.frameNavigated":
                # A new document replaced the old one, even on the same site: the old one's unload beacons
                # can be sent after its CDP session stopped reporting.
                fr = p.get("frame") or {}
                old = frame_url.get((sid, fr.get("id")))
                if old and old != fr.get("url"):
                    left[_origin(old)].append(r["t"])
                frame_url[(sid, fr.get("id"))] = fr.get("url", "")
                continue
            if m in ("Target.attachedToTarget", "Target.targetInfoChanged"):
                ti = p.get("targetInfo", {})
                if m == "Target.attachedToTarget":
                    sessions[p["sessionId"]] = f'{ti.get("type")}:{ti.get("url", "")[:60]}'
                    sess_target[p["sessionId"]] = ti.get("targetId")
                old, new = _origin(target_url.get(ti.get("targetId"), "")), _origin(ti.get("url", ""))
                if old and old != new:
                    left[old].append(r["t"])
                target_url[ti.get("targetId")] = ti.get("url", "")
            elif m in ("Target.detachedFromTarget", "Target.targetDestroyed"):
                tid = p.get("targetId") or sess_target.get(p.get("sessionId"))
                o = _origin(target_url.get(tid, ""))
                if o:
                    left[o].append(r["t"])
            elif m in ("Network.responseReceivedExtraInfo", "Network.responseReceived"):
                h = {k.lower(): v for k, v in ((p.get("headers") or (p.get("response") or {}).get("headers") or {}).items())}
                for u in re.findall(r'https?://[^"\s,;]+', h.get("report-to", "") + " " + h.get("reporting-endpoints", "")):
                    report_eps.add(u.split("?")[0].replace("\\/", "/"))
                if m == "Network.responseReceived":
                    k = (sid, p.get("requestId"))
                    ev[k].add("responseReceived")
                    status[k] = (p.get("response") or {}).get("status", 0)
                    if p.get("response", {}).get("fromServiceWorker"):
                        ev[k].add("fromServiceWorker")
                continue
            if m == "Network.requestWillBeSent":
                rq = p["request"]
                reqs.append({"method": rq.get("method"), "url": rq.get("url"), "sid": sid, "rid": p["requestId"],
                             "type": p.get("type"), "initiator": (p.get("initiator") or {}).get("type"),
                             "target": sessions.get(sid, sid), "redirect": bool(p.get("redirectResponse"))})
            elif m == "Network.webSocketCreated":
                ws.append(p.get("url"))
            elif r.get("kind") == "body":
                if r.get("error"):
                    body_err[(sid, r["requestId"])] = r["error"]
                else:
                    body_ok.add((sid, r["requestId"]))
            elif m and m.startswith("Network.") and "requestId" in p:
                k = (sid, p["requestId"])
                ev[k].add(m.split(".", 1)[1])
                if m == "Network.loadingFailed":
                    ev[k].add("failed:" + (p.get("errorText") or ""))
    return reqs, sessions, ev, body_err, body_ok, ws, left, report_eps, status


def explain_logger_only(r, events):
    if "requestServedFromCache" in events:
        return "served from Blink memory cache (never reaches the network stack)"
    if "fromServiceWorker" in events:
        return "answered by a service worker (no network request for this leg)"
    failed = [x for x in events if x.startswith("failed:")]
    if failed:
        return f"blocked/failed before the network stack ({failed[0][7:] or 'no error text'})"
    if r["type"] == "Preflight" or r["initiator"] == "preflight":
        return "CORS preflight"
    if not (events & {"responseReceived", "loadingFinished", "dataReceived"}):
        return "announced by the page, cancelled before sending (page navigated or closed)"
    return None


def explain_netlog_only(sample, left, report_eps):
    init = sample.get("initiator") or ""
    url = sample["url"]
    if url.split("?")[0] in report_eps:
        return "Reporting API / NEL upload (sent by Chrome's network service, not by the page)"
    if init.startswith(("chrome://", "chrome-untrusted://")):
        return "Chrome's own UI (New Tab page, omnibox) fetched through the browser"
    if any(-3.0 <= t - sample["t"] <= 1.0 for t in left.get(init, [])):
        return BEACON
    if sample["cache_only"]:
        return "cache-only lookup (ONLY_FROM_CACHE): nothing sent, the real fetch is matched"
    if url.startswith(("ws://", "wss://")):
        return "websocket handshake (the logger has it as webSocket events)"
    if init in ("not an origin", "", "null"):
        return "browser-initiated (no page origin: component updates, safe browsing, prefetch, time sync)"
    return None


def compare(netlog_path: str, jsonl_path: str):
    """Return (report, recovered_bodies, netlog_entries).

    recovered_bodies maps url -> bytes, for entries whose body the logger couldn't fetch. netlog_entries are HAR
    entries for requests the page sent that only NetLog saw (unload beacons, and unexplained ones), so that a
    replay can answer them too.
    """
    nl, nl_body, nl_info = netlog_requests(load_netlog(netlog_path))
    lg, sessions, ev, body_err, body_ok, ws, left, report_eps, status = logger_requests(jsonl_path)
    lg_net = [r for r in lg if not (r["url"] or "").startswith(NON_NETWORK)]

    nl_c = collections.Counter(_key(r["method"], r["url"]) for r in nl)
    lg_c = collections.Counter(_key(r["method"], r["url"]) for r in lg_net)
    matched = sum((nl_c & lg_c).values())
    only_nl, only_lg = nl_c - lg_c, lg_c - nl_c

    nl_by = collections.defaultdict(list)
    for r in nl:
        nl_by[_key(r["method"], r["url"])].append(r)
    nl_expl, nl_unexpl, to_add = collections.Counter(), [], []
    for k, n in only_nl.items():
        rs = sorted(nl_by[k], key=lambda r: explain_netlog_only(r, left, report_eps) is None)
        for r in rs[:n]:
            why = explain_netlog_only(r, left, report_eps)
            if why:
                nl_expl[why] += 1
            else:
                nl_unexpl.append({"method": r["method"], "url": r["url"], "initiator": r["initiator"]})
            # Requests the page itself sent belong on the tape, or a replay can't answer them.
            if (why in (None, BEACON) and (r["url"] or "").startswith(("http://", "https://"))
                    and (r["initiator"] or "").startswith(("http://", "https://"))):
                to_add.append(r)
    added = [netlog_entry(r, nl_info.get(r["source"], {}), nl_body.get(r["source"], [])) for r in to_add]

    lg_by = collections.defaultdict(list)
    for r in lg_net:
        lg_by[_key(r["method"], r["url"])].append(r)
    lg_expl, lg_unexpl = collections.Counter(), []
    for k, n in only_lg.items():
        rs = sorted(lg_by[k], key=lambda r: explain_logger_only(r, ev[(r["sid"], r["rid"])]) is None)
        for r in rs[:n]:
            why = explain_logger_only(r, ev[(r["sid"], r["rid"])])
            if why:
                lg_expl[why] += 1
            else:
                lg_unexpl.append({"method": r["method"], "url": r["url"], "type": r["type"]})

    nl_src_by_url = collections.defaultdict(list)
    for r in nl:
        if nl_body.get(r["source"]):
            nl_src_by_url[r["url"]].append(r["source"])
    url_of = {(r["sid"], r["rid"]): r["url"] for r in lg}
    type_of = {(r["sid"], r["rid"]): r["type"] for r in lg}
    missing, recovered = [], {}
    orphans = 0
    for k in body_err:
        if k not in url_of:
            # loadingFinished with no requestWillBeSent in that session: a navigation that moved to a new
            # renderer mid-flight. The request itself is logged (and matched) under the session that started it.
            orphans += 1
            continue
        u = url_of.get(k, "")
        srcs = nl_src_by_url.get(u, [])
        missing.append({"url": u, "type": type_of.get(k), "in_netlog": bool(srcs)})
        if srcs:
            recovered[u] = b"".join(base64.b64decode(b) for b in nl_body[srcs[-1]])

    # Responses that never finished loading (the page didn't read the body, or the recording stopped first)
    # are saved without a body. Recover it from NetLog, or count it as lost: an empty 200 on replay isn't what
    # the page got.
    for k, u in url_of.items():
        evs = ev[k]
        if "responseReceived" not in evs or evs & {"loadingFinished", "loadingFailed"} or k in body_err:
            continue
        st = status.get(k, 0)
        if type_of.get(k) in STREAMING or st in (204, 304) or 300 <= st < 400:
            continue
        srcs = nl_src_by_url.get(u, [])
        missing.append({"url": u, "type": type_of.get(k), "in_netlog": bool(srcs), "unfinished": True})
        if srcs:
            recovered[u] = b"".join(base64.b64decode(b) for b in nl_body[srcs[-1]])

    # Status 0: the logger saw the request go out but never a response, so the tape can't answer it (a shared
    # worker's script, for one). Lost, unless the browser itself failed it (loadingFailed: blocked mixed content,
    # CORS, a cancel) and NetLog shows no response either: then the recording is right, it failed live too.
    nl_urls = {r["url"] for r in nl}
    nl_answered = {r["url"] for r in nl if nl_info.get(r["source"], {}).get("response_headers")}
    for k, u in url_of.items():
        evs = ev[k]
        if evs & {"responseReceived", "loadingFinished"} or k in body_err or k in body_ok:
            continue
        if type_of.get(k) in STREAMING or not (u or "").startswith(("http://", "https://")) or u not in nl_urls:
            continue  # not on the network at all: the logger-only reasons explain it
        if "loadingFailed" in evs and u not in nl_answered:
            continue
        missing.append({"url": u, "type": type_of.get(k), "in_netlog": False, "status0": True})

    lost = [m for m in missing if not m["in_netlog"] and m["type"] not in NO_BODY_EXPECTED]
    report = {
        "netlog_requests": len(nl),
        "logger_requests": len(lg_net),
        "logger_non_network": len(lg) - len(lg_net),
        "matched": matched,
        "netlog_only": sum(only_nl.values()),
        "netlog_only_explained": dict(nl_expl),
        "netlog_only_unexplained": nl_unexpl,
        "logger_only": sum(only_lg.values()),
        "logger_only_explained": dict(lg_expl),
        "logger_only_unexplained": lg_unexpl,
        "bodies_fetched": len(body_ok),
        "bodies_recovered_from_netlog": len(recovered),
        "bodies_without_content_expected": sum(1 for m in missing if not m["in_netlog"] and m["type"] in NO_BODY_EXPECTED),
        "bodies_lost": lost,
        "added_from_netlog": [{"method": r["method"], "url": r["url"]} for r in to_add],
        "body_errors_without_request": orphans,
        "websockets": len(ws),
        "targets_attached": dict(collections.Counter(v.split(":")[0] for v in sessions.values())),
    }
    report["unexplained"] = len(nl_unexpl) + len(lg_unexpl)
    return report, recovered, added


def format_report(r: dict, show: int = 20) -> str:
    lines = [
        f"NetLog requests:    {r['netlog_requests']}",
        f"Logger requests:    {r['logger_requests']}  (+{r['logger_non_network']} data:/blob:/about: never on the network)",
        f"Matched:            {r['matched']}",
        f"NetLog only:        {r['netlog_only']}",
    ]
    for why, n in sorted(r["netlog_only_explained"].items(), key=lambda x: -x[1]):
        lines.append(f"   {n:5d}  {why}")
    lines.append(f"   {len(r['netlog_only_unexplained']):5d}  UNEXPLAINED")
    for x in r["netlog_only_unexplained"][:show]:
        lines.append(f"           {x['method']} {x['url'][:120]}")
    lines.append(f"Logger only:        {r['logger_only']}")
    for why, n in sorted(r["logger_only_explained"].items(), key=lambda x: -x[1]):
        lines.append(f"   {n:5d}  {why}")
    lines.append(f"   {len(r['logger_only_unexplained']):5d}  UNEXPLAINED")
    for x in r["logger_only_unexplained"][:show]:
        lines.append(f"           {x['method']} {x['url'][:120]}")
    lines.append(f"Bodies: {r['bodies_fetched']} fetched, {r['bodies_recovered_from_netlog']} recovered from NetLog, "
                 f"{r['bodies_without_content_expected']} pings/preflights (no body), {len(r['bodies_lost'])} lost")
    for m in r["bodies_lost"][:show]:
        why = ("  (never finished loading)" if m.get("unfinished") else
               "  (no response recorded)" if m.get("status0") else "")
        lines.append(f"           lost: {m['type']} {m['url'][:120]}{why}")
    added = r.get("added_from_netlog") or []
    if added:
        lines.append(f"Added to the tape from NetLog: {len(added)} request(s) the page sent that the logger missed")
        for x in added[:show]:
            lines.append(f"           {x['method']} {x['url'][:120]}")
    verdict = "COMPLETE: every difference is explained" if r["unexplained"] == 0 and not r["bodies_lost"] else \
        f"GAPS: {r['unexplained']} unexplained request(s), {len(r['bodies_lost'])} lost body(ies)"
    lines.append(verdict)
    return "\n".join(lines)
