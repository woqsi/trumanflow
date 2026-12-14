"""Replay hardening: errors surface and never hang a request; the replay Chrome looks like a normal one; nothing
gets past interception; --attach warns. Unit tests use a fake CDP connection; the rest need Chrome.
"""

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest
from escape_site import EscapeSite
from helpers import entry, har

from trumanflow import chrome
from trumanflow.cdp import CDP, browser_ws_url
from trumanflow.chrome import ChromeNotFound, find_chrome
from trumanflow.replay_browser import BrowserReplay, DeadProxy, offline_flags, write_replay_prefs
from trumanflow.tape import Tape

HERE = os.path.dirname(__file__)
REPO = os.path.join(HERE, "..")
EXAMPLE = os.path.join(REPO, "examples", "quotes-toscrape", "tape")

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False
needs_chrome = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")


# ---- unit: the request handler, with a fake CDP connection -------------------------------------------------
class FakeCDP:
    def __init__(self, fail_fulfill: int = 0, message: str = "Invalid header"):
        self.sent: list[tuple[str, dict]] = []
        self.fail_fulfill = fail_fulfill
        self.message = message

    async def send(self, method, params=None, sid=None, timeout=30):
        self.sent.append((method, params or {}))
        if method == "Fetch.fulfillRequest" and self.fail_fulfill:
            self.fail_fulfill -= 1
            raise RuntimeError(json.dumps({"code": -32000, "message": self.message}))
        return {}


def paused(url="https://shop.example.test/", method="GET"):
    return {"requestId": "r1", "request": {"url": url, "method": method, "headers": {}}, "resourceType": "Document"}


def make(tape, fake, **kw):
    r = BrowserReplay(tape, 0, **kw)
    r.cdp = fake
    return r


def test_handler_failure_answers_502_and_is_reported():
    class Broken(Tape):
        def match(self, *a, **k):
            raise ValueError("boom")
    fake = FakeCDP()
    r = make(Broken(har(entry())), fake)
    asyncio.run(r._handle(None, paused()))
    methods = [m for m, _ in fake.sent]
    assert methods == ["Fetch.fulfillRequest"]  # never continueRequest: nothing reaches the network
    assert fake.sent[0][1]["responseCode"] == 502
    assert r.errors and "boom" in r.errors[0]["error"] and r.errors[0]["severity"] == "error"


def test_rejected_response_is_retried_without_bad_headers_and_reported():
    e = entry(resp_headers={"Content-Type": "text/html", "Bad Header": "x", "X-Ok": "1"}, body="hello")
    e["response"]["statusText"] = "Very\nOK"
    fake = FakeCDP(fail_fulfill=1)
    r = make(Tape(har(e)), fake)
    asyncio.run(r._handle(None, paused()))
    last = fake.sent[-1][1]
    assert last["responseCode"] == 200 and "responsePhrase" not in last
    assert [h["name"] for h in last["responseHeaders"]] == ["Content-Type", "X-Ok"]
    assert len(r.errors) == 1 and "1 invalid header" in r.errors[0]["error"] and r.errors[0]["severity"] == "warning"


def test_a_request_the_page_cancelled_is_a_warning_not_a_replay_error():
    """Matrix flake, 8 Dec: with --latency recorded the page can drop a request (it navigated on) while the answer
    is held back; Chrome then says "Invalid InterceptionId". That's not a replay failure: no 502, no retry, no exit 3."""
    fake = FakeCDP(fail_fulfill=2, message="Invalid InterceptionId.")
    r = make(Tape(har(entry(body="hello"))), fake)
    asyncio.run(r._handle(None, paused()))
    assert [p.get("responseCode") for m, p in fake.sent if m == "Fetch.fulfillRequest"] == [200]
    assert [e["severity"] for e in r.errors] == ["warning"] and "cancelled" in r.errors[0]["error"]


def test_response_chrome_never_accepts_gets_502_not_a_hang():
    fake = FakeCDP(fail_fulfill=2)
    r = make(Tape(har(entry(body="hello"))), fake)
    asyncio.run(r._handle(None, paused()))
    assert [p.get("responseCode") for m, p in fake.sent if m == "Fetch.fulfillRequest"] == [200, 200, 502]
    assert any("could not replay" in m["error"] and m["severity"] == "error" for m in r.errors)


def test_unknown_request_is_404_not_continued():
    fake = FakeCDP()
    r = make(Tape(har(entry())), fake)
    asyncio.run(r._handle(None, paused("https://shop.example.test/admin")))
    assert [m for m, _ in fake.sent] == ["Fetch.fulfillRequest"] and fake.sent[0][1]["responseCode"] == 404


def test_replay_prefs_written(tmp_path):
    write_replay_prefs(str(tmp_path))
    prefs = json.loads((tmp_path / "Default" / "Preferences").read_text())
    assert prefs["net"]["network_prediction_options"] == 2
    assert prefs["webrtc"]["ip_handling_policy"] == "disable_non_proxied_udp"


# ---- end to end in Chrome ---------------------------------------------------------------------------------
async def _viewport(port):
    c = await CDP.connect(browser_ws_url(port))
    t = next(x for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page")
    sid = (await c.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True}))["sessionId"]
    await asyncio.sleep(0.5)
    r = await c.send("Runtime.evaluate", {"expression": "[innerWidth, innerHeight]", "returnByValue": True}, sid)
    await c.close()
    return r["result"]["value"]


def _viewport_with(extra):
    prof = tempfile.mkdtemp()
    port = chrome.free_port()
    proc = chrome.launch(prof, port, headless=True, extra_args=extra)
    try:
        return asyncio.run(_viewport(port))
    finally:
        asyncio.run(chrome.close(port, proc))
        shutil.rmtree(prof, ignore_errors=True)


@needs_chrome
def test_replay_chrome_has_the_same_viewport_as_a_plain_one():
    # The DNS-block flag alone makes Chrome show a warning bar that takes 56 px off the page.
    dead = DeadProxy()
    try:
        assert _viewport_with(offline_flags(dead.port)) == _viewport_with([])
    finally:
        dead.close()


@needs_chrome
def test_a_flag_warning_takes_no_height_in_record_or_replay():
    """Linux CI and Docker add --no-sandbox, which makes Chrome show an "unsupported command-line flag" bar (57 px);
    Chrome for Testing adds a banner of its own (56 px). Either one gives record and replay pages of different
    heights, and on the example tape a page 56 px short puts the footer over the login button (0.1.1). On any OS,
    a Chrome trumanflow starts shows neither, recording or replaying."""
    dead = DeadProxy()
    try:
        plain = _viewport_with([])
        assert _viewport_with(["--no-sandbox"]) == plain  # a Chrome started like `record`, on Linux CI or in Docker
        assert _viewport_with(offline_flags(dead.port) + ["--no-sandbox"]) == plain  # ... and like `run`
    finally:
        dead.close()


def test_info_bars_are_hidden_except_in_a_visible_chrome_on_the_real_network(monkeypatch, tmp_path):
    """Headless or offline: no info bars, so pages lay out the same in record and replay. A visible Chrome on the real
    network (`record`, `browser --passthrough`) keeps them: there the --no-sandbox warning is for the person browsing."""
    seen = []

    class Proc:
        def poll(self):
            return None

    monkeypatch.delenv("TRUMANFLOW_TEST_CHROME", raising=False)  # the suite's switch that forces every Chrome headless
    monkeypatch.setattr(chrome, "find_chrome", lambda explicit=None: "chrome")
    monkeypatch.setattr(chrome, "is_up", lambda port: True)
    monkeypatch.setattr(chrome.subprocess, "Popen", lambda args, **kw: seen.append(args) or Proc())

    def hides(**kw):
        chrome.launch(str(tmp_path / str(len(seen))), 1, **kw)
        return "--disable-infobars" in seen[-1]

    assert hides(headless=True, online=True)  # record --headless
    assert not hides(online=True)  # record, visible
    assert hides(headless=True, extra_args=offline_flags(3))  # run
    assert hides(extra_args=offline_flags(3))  # browser, visible, offline
    assert not hides(extra_args=["--test-type"], online=True)  # browser --passthrough, visible


def test_record_and_passthrough_launch_an_online_chrome(monkeypatch, tmp_path):
    """The callers say whether their Chrome is online: `record` always, a replay only with --passthrough."""
    import argparse

    from trumanflow import cli
    from trumanflow.record import record

    calls = []

    class Stop(Exception):
        pass

    def fake_launch(*a, **kw):
        calls.append(kw)
        raise Stop
    monkeypatch.setattr(chrome, "launch", fake_launch)
    with pytest.raises(Stop):
        asyncio.run(record(str(tmp_path / "rec")))
    tape = Tape(har(entry()))
    for passthrough in (False, True):
        a = argparse.Namespace(attach=None, port=None, passthrough=passthrough, chrome=None, quiet=True)
        with pytest.raises(Stop):
            asyncio.run(cli._start_browser(tape, a, headless=False))
    assert [c.get("online", False) for c in calls] == [True, False, True]


def _tf(*args, timeout=180, **kw):
    env = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
    env.update(kw.pop("env", {}))
    return subprocess.run([sys.executable, "-m", "trumanflow", *args], env=env, capture_output=True, text=True,
                          timeout=timeout, cwd=REPO, **kw)


@needs_chrome
def test_readme_playwright_snippet_passes_on_the_example_tape(tmp_path):
    pytest.importorskip("playwright")
    report = tmp_path / "r.json"
    # the README's CI recipe plus `folded`; `any` would also fail on the example's uncompared password (#55)
    r = _tf("run", EXAMPLE, "--quiet", "--timeout", "120", "--fail-on", "missed,off-script,values,folded", "--report",
            str(report), "--", sys.executable, os.path.join(HERE, "playwright_agent.py"))
    assert r.returncode == 0, r.stdout + r.stderr
    d = json.loads(report.read_text())
    assert d["verdict"] == "matched" and d["steps_made"] == d["recorded_steps"]
    assert [s["field"] for s in d["secrets_not_compared"]] == ["password"]


def _escape_tape(tmp_path, site):
    tape = tmp_path / "escape"
    tape.mkdir()
    h = har(entry(url=site.url + "/", body=site.page_html(), mime="text/html"))
    (tape / "tape.har").write_text(json.dumps(h))
    (tape / "trumanflow.json").write_text(json.dumps({"start_url": site.url + "/"}))
    return tape


@needs_chrome
def test_nothing_gets_past_the_replay(tmp_path):
    """Service and shared worker scripts, speculation-rules prefetch, WebRTC STUN, Target.createTarget and a new
    browser context all stay inside the replay. The site is on localhost, which the DNS block can't protect."""
    site = EscapeSite().start()
    try:
        tape = _escape_tape(tmp_path, site)
        report = tmp_path / "r.json"
        r = _tf("run", str(tape), "--mode", "browser", "--quiet", "--timeout", "60", "--report", str(report), "--",
                sys.executable, os.path.join(HERE, "escape_agent.py"))
        assert r.returncode in (0, 1), r.stdout + r.stderr
        assert site.hits == [], site.hits
        assert site.udp_packets == 0
        off = {c["url"].replace(site.url, "") for c in json.loads(report.read_text())["calls"] if c["entry"] is None}
        assert {"/esc/newtarget", "/esc/newcontext", "/sw.js"} <= off, off  # stopped, and reported
    finally:
        site.stop()


@needs_chrome
def test_attach_warns_and_still_intercepts_new_targets(tmp_path):
    site = EscapeSite().start()
    prof = tempfile.mkdtemp()
    port = chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)
    try:
        tape = _escape_tape(tmp_path, site)
        r = _tf("run", str(tape), "--mode", "browser", "--attach", str(port), "--quiet", "--timeout", "60", "--",
                sys.executable, os.path.join(HERE, "escape_agent.py"))
        assert "WARNING: --attach" in r.stderr and "WebRTC" in r.stderr and "--host-resolver-rules" in r.stderr  # AC 36
        hits = [h for h in site.hits if h.startswith("/esc/new")]
        assert hits == [], hits  # the browser-level net works in the agent's own Chrome too
    finally:
        asyncio.run(chrome.close(port, proc))
        shutil.rmtree(prof, ignore_errors=True)
        site.stop()


def test_attach_to_nothing_is_a_clean_error_with_the_chrome_136_hint(tmp_path):
    port = chrome.free_port()
    for args in (("browser", EXAMPLE, "--attach", str(port)), ("record", str(tmp_path / "t"), "--attach", str(port))):
        r = _tf(*args, timeout=30)
        assert r.returncode == 2, r.stderr
        assert "no Chrome debugging port" in r.stderr and "--user-data-dir" in r.stderr and "Traceback" not in r.stderr
