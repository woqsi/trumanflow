"""Recorder completeness: requests only NetLog saw go on the tape, and bodies that never finished loading are
recovered or counted as lost. Unit tests use synthetic logs; the end-to-end tests need Chrome.
"""

import asyncio
import json
import os
import subprocess
import sys

import pytest
from beacon_agent import flow
from helpers import set_start_url
from recording_site import RecordingSite

from trumanflow.chrome import ChromeNotFound, find_chrome
from trumanflow.completeness import compare, netlog_entry
from trumanflow.record import record
from trumanflow.tape import Tape

HERE = os.path.dirname(__file__)
ORIGIN = "https://shop.example.test"

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False
needs_chrome = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")


# ---- unit ----------------------------------------------------------------------------------------------------
def _netlog(tmp_path, events):
    types = {"URL_REQUEST_START_JOB": 1, "URL_REQUEST_JOB_FILTERED_BYTES_READ": 2,
             "HTTP_TRANSACTION_SEND_REQUEST_HEADERS": 3, "HTTP_TRANSACTION_READ_RESPONSE_HEADERS": 4,
             "UPLOAD_DATA_STREAM_INIT": 5}
    evs = [{"type": types[name], "phase": phase, "source": {"id": src}, "time": "1796000000000", "params": params}
           for name, phase, src, params in events]
    p = tmp_path / "netlog.json"
    p.write_text(json.dumps({"constants": {"logEventTypes": types, "timeTickOffset": 0}, "events": evs}))
    return str(p)


def _jsonl(tmp_path, events):
    p = tmp_path / "network.jsonl"
    p.write_text("\n".join(json.dumps({"t": 1796000000.0, "kind": "event", "sid": "S", "method": m, "params": prm})
                           for m, prm in events))
    return str(p)


def _req(rid, url, rtype="Fetch"):
    return ("Network.requestWillBeSent", {"requestId": rid, "type": rtype, "initiator": {"type": "script"},
                                          "request": {"url": url, "method": "GET"}})


def _resp(rid, status=200):
    return ("Network.responseReceived", {"requestId": rid, "response": {"status": status}})


def test_unfinished_body_without_netlog_bytes_is_lost(tmp_path):
    url = f"{ORIGIN}/api/unread"
    nl = _netlog(tmp_path, [("URL_REQUEST_START_JOB", 1, 7, {"method": "GET", "url": url, "initiator": ORIGIN})])
    lg = _jsonl(tmp_path, [_req("1", url), _resp("1")])
    report, recovered, added = compare(nl, lg)
    assert report["bodies_lost"] == [{"url": url, "type": "Fetch", "in_netlog": False, "unfinished": True}]
    assert recovered == {} and added == []


def test_unfinished_body_is_recovered_from_netlog_bytes(tmp_path):
    import base64
    url = f"{ORIGIN}/api/unread"
    nl = _netlog(tmp_path, [("URL_REQUEST_START_JOB", 1, 7, {"method": "GET", "url": url, "initiator": ORIGIN}),
                            ("URL_REQUEST_JOB_FILTERED_BYTES_READ", 0, 7, {"bytes": base64.b64encode(b'{"n":1}').decode()})])
    lg = _jsonl(tmp_path, [_req("1", url), _resp("1")])
    report, recovered, _ = compare(nl, lg)
    assert report["bodies_lost"] == [] and recovered == {url: b'{"n":1}'}


@pytest.mark.parametrize("rtype,status", [("EventSource", 200), ("Fetch", 204), ("Fetch", 304), ("Document", 302)])
def test_unfinished_streams_and_empty_answers_are_not_lost(tmp_path, rtype, status):
    url = f"{ORIGIN}/stream"
    nl = _netlog(tmp_path, [("URL_REQUEST_START_JOB", 1, 7, {"method": "GET", "url": url, "initiator": ORIGIN})])
    report, _, _ = compare(nl, _jsonl(tmp_path, [_req("1", url, rtype), _resp("1", status)]))
    assert report["bodies_lost"] == []


def test_netlog_entry_http1_and_http2():
    r = {"method": "POST", "url": f"{ORIGIN}/beacon?x=1", "initiator": ORIGIN, "t": 1796000000.0}
    e = netlog_entry(r, {"request_headers": ["Host: shop.example.test", "Content-Type: text/plain"],
                         "response_headers": ["HTTP/1.1 204 No Content", "Content-Length: 0"], "upload_size": 14}, [])
    assert (e["response"]["status"], e["response"]["statusText"], e["request"]["bodySize"]) == (204, "No Content", 14)
    assert e["request"]["queryString"] == [{"name": "x", "value": "1"}] and e["_tfFrom"] == "netlog"
    e2 = netlog_entry(r, {"request_headers": {":method": "POST", "content-type": "text/plain"},
                          "response_headers": [":status: 200", "content-type: application/json"]},
                      ["ey" "JvayI6dHJ1ZX0="])
    assert e2["response"]["status"] == 200 and e2["response"]["content"]["text"] == '{"ok":true}'


def test_beacon_body_unknown_matches_any_body_and_reports_no_field_difference():
    from helpers import har

    from trumanflow.diff import diff
    e = netlog_entry({"method": "POST", "url": f"{ORIGIN}/beacon", "initiator": ORIGIN, "t": 1796000000.0},
                     {"response_headers": ["HTTP/1.1 204 No Content"], "upload_size": 14}, [])
    t = Tape(har(e), strict=True)
    assert t.match("POST", f"{ORIGIN}/beacon", '{"ev":"leave"}', "text/plain", "Ping") is not None
    d = diff(t)
    assert d["verdict"] == "matched" and d["field_differences"] == []


# ---- end to end ----------------------------------------------------------------------------------------------
def _record(tmp_path, extra_js=""):
    site = RecordingSite(extra_js).start()
    out = tmp_path / "beacon"

    async def until(port):
        await flow(port, site.url + "/")
    meta = asyncio.run(record(str(out), headless=True, until=until, log=lambda m: None))
    set_start_url(out, site.url + "/")  # resealed: the sidecar's start_url is sealed (A7.5)
    return site, out, meta


def _entries(out, site):
    h = json.loads((out / "tape.har").read_text())
    return {(e["request"]["method"], e["request"]["url"].replace(site.url, "")): e for e in h["log"]["entries"]}


@needs_chrome
@pytest.mark.parametrize("extra_js", ["", "new SharedWorker('/shared-idle.js');"], ids=["plain", "shared-worker"])
def test_unload_beacon_is_on_the_tape_and_unread_body_is_not_silently_empty(tmp_path, extra_js):
    site, out, meta = _record(tmp_path, extra_js)
    try:
        es = _entries(out, site)
        rep = meta["completeness"]
        beacon = es.get(("POST", "/beacon-unload"))
        assert beacon is not None, (rep, list(es))  # QA #2 and #18: was explained away or missing
        assert beacon["response"]["status"] == 204 and beacon["_tfFrom"] == "netlog"
        keepalive = es.get(("POST", "/keepalive-unload"))
        assert keepalive is not None and keepalive["_tfFrom"] == "netlog", list(es)
        added = {x["url"].replace(site.url, "") for x in rep["added_from_netlog"]}
        assert {"/beacon-unload", "/keepalive-unload"} <= added
        unread = es[("GET", "/api/unread")]
        lost_urls = [m["url"].replace(site.url, "") for m in rep["bodies_lost"]]
        assert unread["response"]["content"].get("text") or "/api/unread" in lost_urls  # QA #19
    finally:
        site.stop()


@needs_chrome
def test_agent_identical_to_the_person_passes_with_the_beacon(tmp_path):
    """QA #2: the same flow, beacon and all, must PASS and touch nothing live."""
    site, out, _ = _record(tmp_path)
    try:
        before = len(site.hits)
        report = tmp_path / "r.json"
        r = subprocess.run([sys.executable, "-m", "trumanflow", "run", str(out), "--mode", "browser", "--quiet",
                            "--timeout", "60", "--fail-on", "any", "--report", str(report), "--", sys.executable,
                            os.path.join(HERE, "beacon_agent.py")],
                           env=dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src")), capture_output=True,
                           text=True, timeout=120)
        d = json.loads(report.read_text())
        assert r.returncode == 0 and d["verdict"] == "matched", (r.stdout, d["off_script"], d["missed"])
        assert len(site.hits) == before
    finally:
        site.stop()


# ---- AC 38: status-0 entries --------------------------------------------------------------------------------------
def _sent(url, src, answered=False):
    ev = [("URL_REQUEST_START_JOB", 1, src, {"method": "GET", "url": url, "initiator": ORIGIN})]
    if answered:
        ev.append(("HTTP_TRANSACTION_READ_RESPONSE_HEADERS", 0, src, {"headers": ["HTTP/1.1 200 OK"]}))
    return ev


def test_ac38_status0_without_loading_failed_is_lost(tmp_path):
    url = f"{ORIGIN}/shared.js"
    report, _, _ = compare(_netlog(tmp_path, _sent(url, 7)), _jsonl(tmp_path, [_req("1", url, "Other")]))
    assert [m["url"] for m in report["bodies_lost"]] == [url]


def test_ac38_blocked_mixed_content_stays_complete(tmp_path):
    url = "http://ajax.example.test/jquery.min.js"
    failed = ("Network.loadingFailed", {"requestId": "1", "errorText": "net::ERR_BLOCKED_BY_CLIENT",
                                        "blockedReason": "mixed-content"})
    report, _, _ = compare(_netlog(tmp_path, _sent(url, 7)), _jsonl(tmp_path, [_req("1", url, "Script"), failed]))
    assert report["bodies_lost"] == []


def test_ac38_failed_but_netlog_saw_a_response_is_lost(tmp_path):
    url = f"{ORIGIN}/api/x"
    failed = ("Network.loadingFailed", {"requestId": "1", "errorText": "net::ERR_ABORTED"})
    report, _, _ = compare(_netlog(tmp_path, _sent(url, 7, answered=True)), _jsonl(tmp_path, [_req("1", url), failed]))
    assert [m["url"] for m in report["bodies_lost"]] == [url]
