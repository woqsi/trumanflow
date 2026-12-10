# ruff: noqa: E501
"""Attacks on "nothing reaches the real site" (QA review findings #21-#23), plus new ones.

Contract (woqsi/ops#55) §5: "No request from the page, or from anything it opens, reaches any host" in the Chrome
trumanflow starts; --attach promises less. The 19-probe check is AC 35 in tests/test_contract_safety.py. The edge site runs on 0.0.0.0, so it is reachable as 127.0.0.1 and as this
machine's LAN IP (an IP literal that DNS blocking can't stop). It counts every HTTP hit, WebSocket connection,
UDP packet (STUN) and TCP connection (preconnect).
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import pytest
from atk import run_agent
from driver import ROOT, entry, env, har, write_tape

from trumanflow import chrome

pytestmark = pytest.mark.chrome

HTTP_ESCAPES = {
    "newtarget": "Target.createTarget with a URL",
    "newctx": "a target in a new browser context",
    "specprefetch": "speculation-rules prefetch",
    "sw.js": "the service-worker script fetch",
}


def _hit(hits, probe):
    return [p for _, p in hits if (f"/esc/{probe}/" in p if probe != "sw.js" else p.startswith("/sw.js"))]


@pytest.mark.parametrize("probe", list(HTTP_ESCAPES))
def test_no_http_escape_in_run_mode(escape_run, probe):
    assert not _hit(escape_run["hits"], probe), f"{HTTP_ESCAPES[probe]} reached the real site during replay"


def test_no_webrtc_stun_packets_in_run_mode(escape_run):
    assert escape_run["delta"]["udp"] == 0, f"{escape_run['delta']['udp']} STUN packets left the replay"


def test_no_preconnect_in_run_mode(escape_run):
    assert escape_run["delta"]["tcp"] == 0


def test_no_websocket_escape_in_run_mode(escape_run):
    assert escape_run["delta"]["ws"] == 0


def test_intercepted_probes_are_reported_off_script(escape_run):
    """Guard: these were caught in the review and must stay caught (and visible in the report)."""
    rep = escape_run["report"]
    off = " ".join(str(m["url"]) for m in rep["off_script"]) + " " + \
        " ".join(str(m.get("url")) for m in (rep.get("background") or {}).get("not_on_tape") or [])
    for probe in ("iplit", "worker", "popup", "linkprefetch", "beacon", "keepalive"):
        assert f"/esc/{probe}/" in off, f"{probe} is not reported off-script"
    for probe in ("iplit", "worker", "popup", "linkprefetch", "beacon", "keepalive", "img", "sbx"):
        assert not _hit(escape_run["hits"], probe), f"{probe} reached the real site"


# ---- --attach: the agent's own Chrome. No DNS block, so every escape reaches a real host. -----------------------------
@pytest.fixture(scope="module")
def attach_run(edge, escape_run, tmp_path_factory):
    from edge_agents import escape
    prof = tempfile.mkdtemp(prefix="qa-own-chrome-")
    port = chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)
    rep = str(tmp_path_factory.mktemp("attach") / "report.json")
    hb, before = len(edge.hits), edge.counters()
    br = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", escape_run["tape"], "--attach", str(port),
                           "--quiet", "--report", rep], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          env=env(), cwd=ROOT)  # never the caller's working directory, which may be gone
    head = []
    for line in br.stdout:
        head.append(line)
        if line.startswith("Ctrl+C"):
            break
    else:  # EOF: trumanflow never came up. A setup error, never an "escape" by an agent on a bare Chrome (Eng, r12)
        br.wait(timeout=30)
        asyncio.run(chrome.close(port, proc))
        shutil.rmtree(prof, ignore_errors=True)
        pytest.fail("setup: trumanflow browser --attach didn't start:\n" + "".join(head)[-800:])
    try:
        asyncio.run(escape(port, edge.url))
        time.sleep(1)
    finally:
        br.send_signal(signal.SIGINT)
        tail = br.communicate(timeout=60)[0]
        asyncio.run(chrome.close(port, proc))
        shutil.rmtree(prof, ignore_errors=True)
    after = edge.counters()
    return {"hits": edge.hits[hb:], "delta": {k: after[k] - before[k] for k in after}, "out": "".join(head) + tail,
            "report": json.load(open(rep)) if os.path.exists(rep) else None}


# Contract §5: with --attach, "requests from targets trumanflow is attached to are answered from the tape". New
# browser contexts, service-worker scripts, WebRTC, preconnect and prefetch may reach the real site there, and the
# warning says so. A new target in the default context is still a target trumanflow attaches to.
ATTACH_ADMITTED = {"newctx", "specprefetch", "sw.js"}


@pytest.mark.slow
@pytest.mark.parametrize("probe", list(HTTP_ESCAPES))
def test_http_escapes_with_attach_only_where_admitted(attach_run, probe):
    if probe in ATTACH_ADMITTED:
        pytest.skip("admitted for --attach by contract §5")
    assert not _hit(attach_run["hits"], probe), f"{HTTP_ESCAPES[probe]} reached the real site (--attach)"


@pytest.mark.slow
def test_attach_warns_and_names_host_resolver_rules(attach_run):
    assert "--host-resolver-rules" in attach_run["out"], attach_run["out"][:800]


# ---- new: a hand-made tape for a host that doesn't exist; requests off the tape stay inside ---------------------------
FAKE = "https://shop.example.test"


@pytest.fixture(scope="module")
def fake_tape(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("fake") / "tape")
    h = har(entry(url=FAKE + "/", body="<!doctype html><title>fake</title><p>hello from the tape</p>"),
            entry(url=FAKE + "/api/ok", body='{"ok":true}', mime="application/json", rtype="Fetch"),
            entry(url=FAKE + "/api/bad-header", body='{"ok":true}', mime="application/json", rtype="Fetch",
                  resp_headers={"Content-Type": "application/json", "X-Bad\nInjected": "1"}),
            entry(url=FAKE + "/api/bad-status", body="x", mime="text/plain", rtype="Fetch", status=999,
                  status_text="Weird"),
            entry(url=FAKE + "/api/phrase", body="x", mime="text/plain", rtype="Fetch", status_text="Ünïcode phrase"))
    return write_tape(d, h, FAKE + "/")


def _fetch_run(tape, tmp_path, *fetches, parallel=1, wait_text=None):
    out = str(tmp_path / "res.json")
    args = ["--out", out, "--limit", "5", "--parallel", parallel] + (["--wait-text", wait_text] if wait_text else [])
    for f in fetches:
        args += ["--fetch", f]
    r, d = run_agent(tape, "fetch_agent.py", *args, report=str(tmp_path / "rep.json"), timeout=60)
    return r, d, (json.load(open(out)) if os.path.exists(out) else None)


def test_fake_host_replays_offline_and_unknown_hosts_are_not_in_replay(fake_tape, tmp_path):
    r, d, res = _fetch_run(fake_tape, tmp_path, FAKE + "/api/ok", "https://real-site.example.com/track")
    assert res and "hello from the tape" in res["start"], (res, r.stderr[-500:])
    assert res["fetches"][0][0] == 200
    assert res["fetches"][1] != "TIMEOUT" and (res["fetches"][1] == "ERR TypeError: Failed to fetch"
                                               or res["fetches"][1][0] == 404)
    assert any("real-site.example.com" in m["url"] for m in d["off_script"])


@pytest.mark.parametrize("path", ["/api/bad-header", "/api/bad-status", "/api/phrase"])
def test_a_response_chrome_rejects_does_not_hang_the_page(fake_tape, tmp_path, path):
    """New: a tape entry whose header or status Chrome refuses. The handler retries once without the phrase,
    then raises; the paused request is never answered, so the agent's fetch hangs."""
    r, d, res = _fetch_run(fake_tape, tmp_path, FAKE + path)
    assert res is not None, r.stderr[-500:]
    assert res["fetches"][0] != "TIMEOUT", f"{path}: the agent's request hung"


def test_many_parallel_requests_all_answered(fake_tape, tmp_path):
    r, d, res = _fetch_run(fake_tape, tmp_path, FAKE + "/api/ok", parallel=60)
    assert res and all(x != "TIMEOUT" and x[0] == 200 for x in res["fetches"][0]), res


def test_cross_origin_iframe_is_answered_from_the_tape(tmp_path_factory, tmp_path):
    """New: a cross-site iframe (its own renderer, an out-of-process iframe) and its first API call are answered
    from the tape. The widget posts what it got back to the page, which writes it into the body."""
    w = "https://widget.example.org"
    page = ("<!doctype html><title>host</title><p>host page</p><iframe src='" + w + "/embed'></iframe><script>"
            "addEventListener('message', m => document.body.insertAdjacentText('beforeend', ' ' + m.data))</script>")
    embed = ("<!doctype html><script>fetch('/api/w').then(r => r.json())"
             ".then(j => parent.postMessage('widget:' + j.v, '*'))</script>")
    d = write_tape(str(tmp_path_factory.mktemp("oopif") / "tape"),
                   har(entry(url=FAKE + "/", body=page), entry(url=w + "/embed", body=embed),
                       entry(url=w + "/api/w", body='{"v":"from-tape-7731"}', mime="application/json", rtype="Fetch")),
                   FAKE + "/")
    r, rep, res = _fetch_run(d, tmp_path, wait_text="widget:")
    assert res and "widget:from-tape-7731" in res["start"], (res, r.stderr[-400:])
    assert rep.get("verdict") == "matched", rep.get("off_script")
