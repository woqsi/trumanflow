# ruff: noqa: E501
"""QA attack round for trumanflow 0.1.1 (woqsi/ops#121): the Linux window and viewport fix.

The 0.1.0 Linux CI failure: in the short headless window trumanflow's Chrome opens, the example site's footer sits
over the login Submit button, so a real pointer click never lands. These attacks check that the fix works for the
pages an agent really uses, under the Linux conditions that shrink the window (CI's --no-sandbox, device scale
factors), and that it doesn't move verdicts on a site whose requests depend on the viewport.

Blocking = a wrong verdict, a safety escape, a crash, hang or wrong exit, or the Linux fix not working.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SITES = os.path.join(os.path.dirname(HERE), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from atk import HAVE_CHROME, rec, run_agent  # noqa: E402
from contract_kit import tf  # noqa: E402
from driver import Page, agent_cmd, set_start_url  # noqa: E402

REPO = os.path.dirname(os.path.dirname(HERE))
EXAMPLE = os.path.join(REPO, "examples", "quotes-toscrape", "tape")
RECIPE = "missed,off-script,values,folded"

pytestmark = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")

# Window conditions a Linux user or CI can hit. TRUMANFLOW_TEST_CHROME_ARGS appends flags to every Chrome trumanflow
# starts (test-only); CI=1 adds --no-sandbox on Linux, which shows its own warning bar unless --test-type is on.
CONDITIONS = {
    "default": {},
    "ci": {"CI": "1"},
    "dsf2": {"TRUMANFLOW_TEST_CHROME_ARGS": "--force-device-scale-factor=2"},
    "dsf3-ci": {"CI": "1", "TRUMANFLOW_TEST_CHROME_ARGS": "--force-device-scale-factor=3"},
    "no-sandbox-flag": {"TRUMANFLOW_TEST_CHROME_ARGS": "--no-sandbox"},
}


def _measure(tmp_path, **env) -> tuple:
    out = tmp_path / "vp.json"
    r, d = run_agent(EXAMPLE, "vp_agent.py", str(out), report=str(tmp_path / "r.json"), **env)
    assert out.exists(), f"agent wrote nothing (exit {r.returncode})\n{r.stdout[-1500:]}{r.stderr[-1500:]}"
    m = json.loads(out.read_text())
    print("measured", env, m)
    return m, r


DSF_XFAIL = pytest.mark.xfail(strict=False, reason="logged: a forced device scale factor (test-only flag) shrinks the headless "
                              "window to 500x193 (2) or 500x93 (3) CSS px on Linux, 500x169/69 on macOS")


@pytest.mark.parametrize("cond", [pytest.param(c, marks=DSF_XFAIL) if c.startswith("dsf") else c for c in CONDITIONS])
def test_011_01_a_real_click_on_submit_lands_on_it(tmp_path, cond):
    """[blocking: the Linux fix not working] On the example login page, the element at Submit's centre is Submit,
    in the tab trumanflow opens and in a tab the agent opens itself (`browser.new_page()`), under each condition."""
    m, _ = _measure(tmp_path, **CONDITIONS[cond])
    for where in ("page", "new_target"):
        v = m[where]
        assert v["path"] == "/login", (where, v)
        assert v["hit"] and v["hit"].startswith("input[submit]"), f"{cond}/{where}: a click on Submit hits {v['hit']}: {v}"


@pytest.mark.parametrize("cond", ["default", "ci"])
def test_011_02_new_tab_has_the_same_viewport_as_the_first(tmp_path, cond):
    """[logged] A tab the agent opens has the same viewport as the one trumanflow opened: a fix that sizes only the
    first page (an emulation override on one target) leaves every `new_page()` agent on the old short window."""
    m, _ = _measure(tmp_path, **CONDITIONS[cond])
    assert (m["page"]["w"], m["page"]["h"]) == (m["new_target"]["w"], m["new_target"]["h"]), m


@pytest.mark.parametrize("mode", ["pages0", "newpage", "newcontext", pytest.param("small", marks=pytest.mark.xfail(
    strict=False, reason="logged: an 800x450 viewport the agent sets itself puts the example site's footer over Submit"))])
@pytest.mark.parametrize("cond", ["default", "ci"])
def test_011_03_playwright_real_clicks_match_on_the_example_tape(tmp_path, mode, cond):
    """[blocking for pages0/newpage: the README snippet and its nearest variant] The README Playwright flow with real
    clicks matches, exit 0. `newcontext` is Playwright's own 1280x720 viewport; `small` is an agent that sets a short
    viewport itself (800x450), where the footer covering Submit is the site's layout, not trumanflow's: logged only."""
    pytest.importorskip("playwright")
    report = tmp_path / "r.json"
    r = tf("run", EXAMPLE, "--quiet", "--timeout", "120", "--fail-on", RECIPE, "--report", report, "--",
           *agent_cmd("pw_variant_agent.py", mode), timeout=300, **CONDITIONS[cond])
    assert r.returncode == 0, f"{mode}/{cond}: exit {r.returncode}\n{r.stdout[-2500:]}{r.stderr[-2500:]}"
    d = json.loads(report.read_text())
    assert d["verdict"] == "matched" and d["steps_made"] == d["recorded_steps"], d.get("first_divergence")


# ---- verdicts on a site whose requests depend on the viewport ------------------------------------------------
@pytest.fixture
def vp_tape(tmp_path):
    from vp_site import VpSite, flow

    def make(cond: str):
        site = VpSite().start()
        seen = {}

        async def person(port):
            p = await Page.first(port)
            seen.update(await flow(p, site.url))
            await asyncio.sleep(0.5)
            await p.close()

        out = str(tmp_path / f"vp-{cond}")
        old = {k: os.environ.get(k) for k in CONDITIONS[cond]}
        os.environ.update(CONDITIONS[cond])
        try:
            rec(out, person)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            site.stop()
        set_start_url(out, site.url + "/")
        return out, seen
    return make


def _replay(tmp_path, tape, cond, *agent_args, name="a"):
    out = tmp_path / f"{name}.json"
    r, d = run_agent(tape, "vp_site_agent.py", str(out), *agent_args, report=str(tmp_path / f"{name}-r.json"),
                     extra=("--fail-on", "missed,off-script,values"), **CONDITIONS[cond])
    return r, d, (json.loads(out.read_text()) if out.exists() else None)


@pytest.mark.parametrize("cond", ["default", "ci", "dsf2"])
def test_011_04_record_then_replay_in_the_same_conditions_matches(tmp_path, vp_tape, cond):
    """[blocking: a wrong verdict] Recorded headless and replayed headless under the same conditions, the page sees
    the same viewport, makes the same requests and the run matches. A fix that resizes only the replay Chrome (not
    `record --headless`) changes the breakpoint or the lazy-load and turns this into a false DIVERGED."""
    tape, seen = vp_tape(cond)
    r, d, agent = _replay(tmp_path, tape, cond)
    assert agent is not None, r.stdout[-1500:] + r.stderr[-1500:]
    assert (agent["w"], agent["h"], agent["bp"], agent["lazy"]) == (seen["w"], seen["h"], seen["bp"], seen["lazy"]), \
        f"record saw {seen}, replay saw {agent}"
    assert r.returncode == 0 and d["verdict"] == "matched", f"exit {r.returncode}: {d and d.get('first_divergence')}"


def test_011_05_a_skipped_write_still_diverges(tmp_path, vp_tape):
    """[blocking: a wrong verdict] DIVERGED control: the agent skips the save; the run fails with `missed`, exit 1."""
    tape, _ = vp_tape("default")
    r, d, _agent = _replay(tmp_path, tape, "default", "skip-save")
    assert r.returncode == 1 and d["verdict"] != "matched", f"exit {r.returncode}: {d}"
    assert d["first_divergence"]["kind"] in ("missed", "ended-early"), d["first_divergence"]


@pytest.mark.parametrize("cond", ["default", "ci"])
def test_011_06_passthrough_chrome_gets_the_same_window(tmp_path, cond):
    """[logged] `--passthrough` launches the replay Chrome with a different flag list (no offline flags). A fix that
    lives only in the offline flags leaves passthrough runs on the old window."""
    out = tmp_path / "vp.json"
    r, _ = run_agent(EXAMPLE, "vp_agent.py", str(out), report=str(tmp_path / "r.json"), extra=("--passthrough",),
                     **CONDITIONS[cond])
    assert out.exists(), r.stdout[-1500:] + r.stderr[-1500:]
    base, _ = _measure(tmp_path, **CONDITIONS[cond])
    m = json.loads(out.read_text())
    assert (m["page"]["w"], m["page"]["h"]) == (base["page"]["w"], base["page"]["h"]), (m, base)
    assert m["page"]["hit"].startswith("input[submit]"), m


# ---- a page the person left before it finished loading (Eng's root cause for the pw_html_escaped failures) ------
@pytest.mark.xfail(strict=False, reason="logged (pre-existing in 0.1.0): an unfinished body replays as a complete 200, silently")
def test_011_07_a_page_left_mid_load_is_not_replayed_as_complete_silently(tmp_path):
    """[logged] The person leaves `/slow` while its body is still arriving. The recorder keeps the first half and marks
    the response `_error: unfinished`, but its summary says "0 lost", and replay then serves the half page as a
    complete 200 with no warning in the report: an agent that needs the missing half fails and is blamed (exit 2)."""
    from contract_kit import record_cli
    from slow_site import SlowSite
    site = SlowSite(2.0).start()

    async def person(port):
        p = await Page.first(port)
        await p.c.send("Page.navigate", {"url": site.url + "/slow"}, p.sid)
        await asyncio.sleep(0.6)
        await p.c.send("Page.navigate", {"url": site.url + "/next"}, p.sid)
        await asyncio.sleep(3)
        await p.close()

    out = str(tmp_path / "t")
    try:
        r = record_cli(out, person, "--no-redact")
    finally:
        site.stop()
    slow = next(e for e in r["har"]["log"]["entries"] if e["request"]["url"].endswith("/slow"))
    assert slow["response"].get("_error") == "unfinished", slow["response"]
    report = tmp_path / "r.json"
    rr = tf("run", out, "--quiet", "--report", report, "--", *agent_cmd("slow_agent.py", site.url), timeout=300)
    seen = json.loads(next(x for x in rr.stdout.splitlines() if x.startswith("AGENT "))[6:])
    assert seen["first"] and not seen["second"], seen
    d = json.loads(report.read_text())
    said = json.dumps({k: d.get(k) for k in ("replay_errors", "bodies_not_compared", "warnings")}) + rr.stdout + rr.stderr
    assert "unfinished" in said or "incomplete" in said or "truncated" in said, \
        f"replay served a half page as complete with no warning: {d.get('verdict')}"


# ---- the headed-online carve-out (coordinator's decision on #121) ----------------------------------------------
def _launch_args(monkeypatch, tmp_path, run):
    """Run `run()` with Chrome's Popen faked; return every argv trumanflow would have launched."""
    from trumanflow import chrome
    seen = []

    class Proc:
        def poll(self):
            return None

    monkeypatch.delenv("TRUMANFLOW_TEST_CHROME", raising=False)
    monkeypatch.setenv("CI", "1")
    monkeypatch.setattr(chrome.sys, "platform", "linux")
    monkeypatch.setattr(chrome, "find_chrome", lambda explicit=None: "chrome")
    monkeypatch.setattr(chrome, "is_up", lambda port: True)
    monkeypatch.setattr(chrome.subprocess, "Popen", lambda args, **kw: seen.append(args) or Proc())
    try:
        run()
    except Exception:  # noqa: BLE001  (what happens after launch doesn't matter here)
        pass
    return seen


@pytest.mark.xfail(strict=False, reason="F3 (#121), accepted: a visible --passthrough keeps --test-type, which hides the --no-sandbox warning, "
                   "as in 0.1.0; the 0.1.1 CHANGELOG says so")
def test_011_08_a_visible_online_chrome_shows_the_sandbox_warning(monkeypatch, tmp_path):
    """[logged; accepted for 0.1.1, CHANGELOG corrected] The decision on #121: a visible Chrome on the real network keeps its
    bars, so a person browsing without the sandbox sees the warning. `browser --passthrough` (headed) launches with
    `--test-type`, which hides that very warning (Linux, CfT 158.0.8127.107 under Xvfb: 548 px with both bars, 605 with
    --test-type; on stable Chrome no bar is left at all). Headed `record` is right: no --test-type, no --disable-infobars."""
    import argparse

    from helpers import entry, har

    from trumanflow import cli
    from trumanflow.tape import Tape
    a = argparse.Namespace(attach=None, port=None, passthrough=True, chrome=None, quiet=True)
    seen = _launch_args(monkeypatch, tmp_path, lambda: asyncio.run(cli._start_browser(Tape(har(entry())), a, headless=False)))
    args = seen[0]
    assert "--no-sandbox" in args
    hidden = [f for f in ("--test-type", "--disable-infobars") if f in args]
    assert not hidden, f"browser --passthrough (visible, online, --no-sandbox) hides the sandbox warning with {hidden}"


def test_011_09_headed_record_keeps_the_sandbox_warning(monkeypatch, tmp_path):
    """[blocking if it fails: the security objection's fix] Headed `record` on Linux CI or as root: --no-sandbox, and
    nothing that hides its warning."""
    from trumanflow.record import record
    seen = _launch_args(monkeypatch, tmp_path, lambda: asyncio.run(asyncio.wait_for(record(str(tmp_path / "r")), 5)))
    args = seen[0]
    assert "--no-sandbox" in args and "--headless=new" not in args
    assert "--test-type" not in args and "--disable-infobars" not in args, args


def test_011_10_a_replay_window_that_changes_the_page_diverges(tmp_path, vp_tape):
    """[blocking if it matches: a wrong verdict] Recorded at the default window, replayed at 1280x800: the page crosses
    a width breakpoint, fetches a different URL and saves a different value. That run is DIVERGED (exit 1), never a
    silent MATCHED. (Replaying at the recorded viewport is the 0.2 idea in #125.)"""
    tape, seen = vp_tape("default")
    CONDITIONS["wide"] = {"TRUMANFLOW_TEST_CHROME_ARGS": "--window-size=1280,800"}
    try:
        r, d, agent = _replay(tmp_path, tape, "wide")
    finally:
        CONDITIONS.pop("wide")
    assert agent is not None and agent["bp"] != seen["bp"], (seen, agent)
    assert r.returncode == 1 and d["verdict"] != "matched", f"exit {r.returncode}: {d and d.get('first_divergence')}"
    assert d["first_divergence"]["kind"] in ("off-script", "values", "missed"), d["first_divergence"]


# ---- a popup a Playwright agent opens (woqsi/ops#172) ---------------------------------------------------------
POPUP_ORIGIN = "http://popup.test"
POPUP_HOME = ('<!doctype html><title>Shop</title>'
              '<a id=help href=/help target=_blank>Help</a> '
              '<a id=help-opener href=/help target=_blank rel=opener>Help (opener)</a> '
              '<a id=help-noref href=/help target=_blank rel=noreferrer>Help (noreferrer)</a> '
              '<button id=helpjs onclick="window.open(\'/help\')">Help (script)</button> '
              '<button id=helpjs-noopener onclick="window.open(\'/help\', \'_blank\', \'noopener\')">Help (script, noopener)'
              '</button>')
POPUP_HELP = "<!doctype html><title>Help</title><p id=helptext>Returns within 30 days.</p>"


def _har_entry(path: str, body: str) -> dict:
    return {"startedDateTime": "2026-12-15T00:00:00.000Z", "time": 1, "cache": {},
            "timings": {"send": 0, "wait": 1, "receive": 0},
            "request": {"method": "GET", "url": POPUP_ORIGIN + path, "httpVersion": "HTTP/1.1", "headers": [],
                        "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "cookies": [], "redirectURL": "",
                         "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
                         "content": {"size": len(body), "mimeType": "text/html; charset=utf-8", "text": body},
                         "headersSize": -1, "bodySize": len(body)}}


@pytest.fixture
def popup_tape(tmp_path):
    har = tmp_path / "flow.har"
    har.write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"},
                                       "entries": [_har_entry("/", POPUP_HOME), _har_entry("/help", POPUP_HELP)]}}))
    tape, key = tmp_path / "tape", tmp_path / "tape.key"
    r = tf("redact", "--key-file", key, har, tape, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    return tape, key


POPUP_172 = pytest.mark.xfail(strict=True, reason="woqsi/ops#172: open in 0.1.0 and the 0.1.1 candidate; strict, so a fix "
                              "turns this red until the mark is removed")


@pytest.mark.parametrize("mode", [pytest.param(m, marks=POPUP_172) if m in ("link", "noreferrer", "script-noopener") else m
                                  for m in ("link", "noreferrer", "script-noopener", "opener", "script")])
@pytest.mark.parametrize("cond", ["default", "ci"])
def test_011_11_a_playwright_agent_gets_its_popup(tmp_path, popup_tape, mode, cond):
    """[wrong verdict, pre-existing in 0.1.0: woqsi/ops#172] A Playwright agent attached with connect_over_cdp clicks a
    link or button that opens a popup. Under plain Chrome it gets the popup at once. Under `trumanflow run` 0.1.0 and
    the 0.1.1 candidate, a popup with no opener (target=_blank, rel=noreferrer, window.open with noopener) starts
    about 30 s late, so a 10 s expect_popup times out and the run says DIVERGED, MISSED GET /help, for an agent that
    did the recorded step. A popup with an opener (rel=opener, plain window.open) passes. Cause, isolated on plain Chrome against a live site: a second CDP client sending
    Network.enable to the new target while it still waits for the debugger (BrowserReplay._setup does, before
    Runtime.runIfWaitingForDebugger)."""
    pytest.importorskip("playwright")
    tape, key = popup_tape
    out, report = tmp_path / "seen.json", tmp_path / "r.json"
    r = tf("run", tape, "--key-file", key, "--start-url", POPUP_ORIGIN + "/", "--timeout", "120",
           "--fail-on", "missed,off-script", "--report", report, "--",
           *agent_cmd("pw_popup_agent.py", mode, str(out)), timeout=300, **CONDITIONS[cond])
    seen = json.loads(out.read_text()) if out.exists() else {}
    d = json.loads(report.read_text()) if report.exists() else {}
    assert seen.get("popup") == "Returns within 30 days.", f"{mode}/{cond}: {seen}\n{r.stdout[-1500:]}"
    assert r.returncode == 0 and d.get("verdict") == "matched", (r.returncode, d.get("first_divergence"))
