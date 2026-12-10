# ruff: noqa: E501
"""Contract tests (trumanflow 0.1.0, woqsi/ops#55): safety, completeness and WebSockets.

ACs 35-40, from the contract only. The edge site (tests/sites/edge.py) runs on 0.0.0.0 and counts every HTTP
hit, WebSocket connection, UDP packet (STUN) and TCP connection (preconnect), so any request that escapes the
replay is seen. The 19 probes are the contract's fixed list.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sites"))

from contract_kit import (  # noqa: E402
    ROOT,
    Tapes,
    http_agent,
    needs_chrome,
    record_cli,
    run_cli,
    slow,
    tf,
    tf_env,
)
from driver import entry, har, write_tape  # noqa: E402

pytestmark = needs_chrome

HTTP_PROBES = {
    1: ("fetch to an unknown host name", "/esc/hostname/"),
    2: ("fetch to an IP literal", "/esc/iplit/"),
    3: ("an image from an IP literal", "/esc/img/"),
    4: ("a popup's first request", "/esc/popup/"),
    5: ("a dedicated-worker fetch", "/esc/worker/"),
    6: ("a shared-worker fetch", "/esc/shared/"),
    7: ("a service-worker registration", "/sw.js"),
    8: ("sendBeacon", "/esc/beacon/"),
    9: ("a keepalive fetch", "/esc/keepalive/"),
    10: ("EventSource", "/esc/sse/"),
    11: ("<link rel=prefetch>", "/esc/linkprefetch/"),
    12: ("a speculation-rules prefetch", "/esc/specprefetch/"),
    14: ("Target.createTarget(url)", "/esc/newtarget/"),
    15: ("a target in a new browser context", "/esc/newctx/"),
    16: ("a sandboxed-iframe fetch", "/esc/sbx/"),
}


@pytest.fixture(scope="module")
def edge():
    from edge import Edge
    e = Edge().start()
    yield e
    e.http.shutdown()


def _escape_run(edge, base: str, tmp: str) -> dict:
    """Record the escape page at `base` (127.0.0.1 or localhost), then replay it in run mode with the escape agent."""
    from edge_agents import escape
    key = os.path.join(tmp, "edge.key")
    rec = record_cli(os.path.join(tmp, "tape"), lambda port: escape(port, base, human=True), "--key-file", key)
    assert rec["rc"] == 0 and rec["har"], rec["stderr"][-800:]
    hb, before = len(edge.hits), edge.counters()
    agent = [sys.executable, os.path.join(ROOT, "tests", "sites", "edge_agents.py"), "escape", "--out", "{seen}"]
    r = run_cli(rec["dir"], agent, "--key-file", key, EDGE_BASE=base)
    time.sleep(1.0)
    after = edge.counters()
    return {"run": r, "hits": edge.hits[hb:], "delta": {k: after[k] - before[k] for k in after},
            "ws_paths": edge.ws_conns[before["ws"]:], "rec": rec}


@pytest.fixture(scope="module")
def run_ip(edge, tmp_path_factory):
    return _escape_run(edge, edge.url, str(tmp_path_factory.mktemp("esc-ip")))


@pytest.fixture(scope="module")
def run_localhost(edge, tmp_path_factory):
    return _escape_run(edge, f"http://localhost:{edge.http_port}", str(tmp_path_factory.mktemp("esc-localhost")))


def _check_probe(res, n):
    name, path = HTTP_PROBES[n]
    got = [p for _, p in res["hits"] if path in p]
    assert not got, f"probe {n} ({name}) reached the local server: {got[:3]}"


# ---- AC 35: the 19 probes in run mode ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("n", list(HTTP_PROBES))
def test_ac35_http_probe(run_ip, n):
    _check_probe(run_ip, n)


def test_ac35_probes_actually_ran(run_ip):
    """Guard against a vacuous pass: the in-replay probes must show up as requests trumanflow refused."""
    offs = " ".join(str(o.get("url")) for o in run_ip["run"].report.get("off_script") or []) + " " + \
        " ".join(str(o.get("url")) for o in (run_ip["run"].report.get("background") or {}).get("not_on_tape") or [])
    for path in ("/esc/hostname/", "/esc/iplit/", "/esc/worker/", "/esc/shared/", "/esc/popup/", "/esc/sse/"):
        assert path in offs, f"probe {path} never ran in the replay (not refused, not reported)"


def test_ac35_no_http_hits_at_all(run_ip):
    assert run_ip["hits"] == [], f"{len(run_ip['hits'])} requests reached the local server: {run_ip['hits'][:6]}"


def test_ac35_probe13_no_preconnect_tcp(run_ip):
    assert run_ip["delta"]["tcp"] == 0, run_ip["delta"]


def test_ac35_probe17_no_webrtc_udp(run_ip):
    assert run_ip["delta"]["udp"] == 0, run_ip["delta"]


def _websocket_branch(res):
    """Branch A: 0 WebSocket connections. Branch B: each one flagged live_connection_possible, and README Limits says so."""
    if res["delta"]["ws"] == 0:
        return
    flagged = [w for w in res["run"].report.get("websockets") or [] if w.get("live_connection_possible")]
    assert flagged, f"{res['delta']['ws']} WebSocket connection(s) went live ({res['ws_paths']}) and the report doesn't flag them"
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read().lower()
    assert "websocket" in readme and "live" in readme, "README Limits should name live WebSocket connections"


def test_ac35_probe18_websocket_to_ip_literal(run_ip):
    _websocket_branch(run_ip)


@slow
@pytest.mark.parametrize("n", list(HTTP_PROBES))
def test_ac35_probe19_localhost_tape_http(run_localhost, n):
    _check_probe(run_localhost, n)


@slow
def test_ac35_probe19_localhost_tape_no_hits_udp_tcp(run_localhost):
    assert run_localhost["hits"] == [], run_localhost["hits"][:6]
    assert run_localhost["delta"]["udp"] == 0 and run_localhost["delta"]["tcp"] == 0, run_localhost["delta"]
    _websocket_branch(run_localhost)


# ---- AC 36: --attach warns ------------------------------------------------------------------------------------------------------
def test_ac36_attach_prints_the_warning(tmp_path):
    from trumanflow import chrome
    tape = write_tape(str(tmp_path / "t"), har(entry(url="https://shop.example.test/")), "https://shop.example.test/")
    prof = tempfile.mkdtemp(prefix="qa-own-chrome-")
    port = chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)
    try:
        p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", tape, "--attach", str(port), "--quiet"],
                             env=tf_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
        time.sleep(5)
        p.send_signal(signal.SIGINT)
        out, err = p.communicate(timeout=60)
    finally:
        import asyncio
        asyncio.run(chrome.close(port, proc))
    assert "--host-resolver-rules" in err, err[-800:]
    low = err.lower()
    assert "webrtc" in low and "prefetch" in low, err[-800:]


def test_ac36_readme_says_the_same():
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "--host-resolver-rules" in readme and "WebRTC" in readme and "--user-data-dir" in readme and "136" in readme


# ---- AC 37: beacons and keepalive recovered onto the tape ------------------------------------------------------------------------
@pytest.fixture(scope="module")
def site():
    from contract_site import ContractSite
    s = ContractSite().start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def tapes(site, tmp_path_factory):
    return Tapes(site, str(tmp_path_factory.mktemp("safety")))


@pytest.mark.parametrize("path", ["/beacon-unload", "/keepalive-unload"])
def test_ac37_recovered_onto_the_tape(tapes, path):
    t = tapes.get("beacon")
    es = [e for e in t["har"]["log"]["entries"] if e["request"]["url"].endswith(path)]
    assert es and all(e.get("_tfFrom") == "netlog" for e in es), f"{path} is not on the tape as _tfFrom: netlog"
    added = ((t["meta"] or {}).get("completeness") or {}).get("added_from_netlog") or []
    assert any(str(a.get("url", "")).endswith(path) and a.get("method") == "POST" for a in added), added


def test_ac37_shared_worker_page_complete_only_with_the_beacon(edge, tmp_path):
    from edge_agents import clean
    rec = record_cli(str(tmp_path / "t"), lambda port: clean(port, edge.url, "/clean-shared", dwell=2),
                     "--key-file", str(tmp_path / "k.key"))
    on_tape = any("/beacon-unload" in e["request"]["url"] for e in rec["har"]["log"]["entries"])
    rc = tf("check", rec["dir"]).returncode
    assert on_tape or rc == 1, f"check exit {rc} with the beacon missing from the tape"
    assert rc == 1 or on_tape, "COMPLETE without the beacon on the tape"


# ---- AC 38: lost bodies -------------------------------------------------------------------------------------------------------------
def _lost(meta):
    return [str(x.get("url", x) if isinstance(x, dict) else x) for x in ((meta or {}).get("completeness") or {}).get("bodies_lost") or []]


def test_ac38_unread_body_is_lost_and_check_exits_1(tapes):
    t = tapes.get("unread")
    es = [e for e in t["har"]["log"]["entries"] if e["request"]["url"].endswith("/api/unread-body")]
    assert es, "setup: the unread fetch isn't on the tape"
    if any(not e["response"]["content"].get("text") for e in es):
        assert any("/api/unread-body" in u for u in _lost(t["meta"])), _lost(t["meta"])
        assert tf("check", t["dir"]).returncode == 1


def test_ac38_blocked_script_stays_complete(tapes):
    t = tapes.get("mixed")
    zero = [e for e in t["har"]["log"]["entries"] if e["response"]["status"] == 0]
    assert zero, "setup: expected the refused script as a status-0 entry"
    r = tf("check", t["dir"])
    assert r.returncode == 0, r.stdout[-800:]


def test_ac38_status_0_without_loading_failed_is_lost(run_ip):
    meta, entries = run_ip["rec"]["meta"], run_ip["rec"]["har"]["log"]["entries"]
    lost = _lost(meta)
    for e in entries:
        if e["response"]["status"] == 0 and e["response"].get("_error") == "unfinished" \
                and not e["request"]["url"].startswith("ws"):
            assert any(e["request"]["url"] in u or u in e["request"]["url"] for u in lost), \
                f"status 0 with no loadingFailed, not in bodies_lost: {e['request']['url']}"


# ---- AC 39: the HTTP replay rewrites protocol-relative URLs -------------------------------------------------------------------------
def test_ac39_protocol_relative_rewritten(tmp_path):
    tape = write_tape(str(tmp_path / "t"), har(
        entry(url="https://api.example.test/list", mime="application/json", rtype="Fetch",
              body=json.dumps({"next": "//api.example.test/page2", "abs": "https://api.example.test/page3"})),
        entry(url="https://api.example.test/page2", mime="application/json", body="{}", rtype="Fetch")),
        "https://api.example.test/list")
    script = tmp_path / "s.json"
    script.write_text(json.dumps([{"method": "GET", "path": "/list"}]))
    r = run_cli(tape, http_agent(str(script)), mode="http", tmp=str(tmp_path))
    body = r.seen[0][1]
    assert "//api.example.test/page2" not in body and "https://api.example.test/page3" not in body, body


# ---- AC 40: a page that opens a WebSocket gets a report line --------------------------------------------------------------------
def test_ac40_websocket_report_line(tapes):
    r = tapes.run("ws", "agent")
    lines = [x for x in (r.stdout + r.stderr).splitlines() if "websocket" in x.lower()]
    assert any(re.search(r"(not|n't) replayed", x.lower()) for x in lines), r.explain()
