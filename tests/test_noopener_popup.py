"""#172: a popup opened without an opener starts at once, in record and in replay.

Chrome answers Network.enable and Page.enable on a new noopener popup only once the popup runs. trumanflow attaches
every target paused, and it used to wait for those replies before letting the target run, so a noopener popup sat
blank until a 30 s CDP timeout (60 s in record). An agent's popup wait ran out first, and a recording stopped in
that time lost the popup's first request (silently with --attach, where there is no NetLog to recover it).

Each test clicks a link with a real mouse event and needs a page at /help within 10 s. The popup kinds: a plain
target=_blank link, rel=noreferrer, and window.open with noopener (all noopener), and rel=opener as the control.
"""

import asyncio
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from trumanflow import chrome
from trumanflow.cdp import CDP, browser_ws_url
from trumanflow.chrome import ChromeNotFound, find_chrome
from trumanflow.record import record

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False

pytestmark = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")
HERE = os.path.dirname(__file__)
LIMIT = 10.0
BOX = "display:block;width:200px;height:40px"
LINKS = {
    "target_blank": f'<a id="help" href="/help" target="_blank" style="{BOX}">Help</a>',
    "noreferrer": f'<a id="help" href="/help" target="_blank" rel="noreferrer" style="{BOX}">Help</a>',
    "window_open_noopener": f'<a id="help" href="#" style="{BOX}" '
                            "onclick=\"window.open('/help', '_blank', 'noopener'); return false\">Help</a>",
    "opener_control": f'<a id="help" href="/help" target="_blank" rel="opener" style="{BOX}">Help</a>',
}
KINDS = list(LINKS)
HELP = "<!doctype html><title>Help</title><p id=t>help</p>"


def home(kind):
    return f"<!doctype html><title>Shop</title>{LINKS[kind]}"


class Site:
    def __init__(self):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                kind = self.path.removeprefix("/k/")
                body = HELP if self.path == "/help" else home(kind) if kind in LINKS else None
                b = (body or "not found").encode()
                self.send_response(200 if body else 404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()


async def click_help(port: int, start: str) -> float:
    """Open `start` in the first tab, click #help, return the seconds until a page is at /help."""
    c = await CDP.connect(browser_ws_url(port))
    try:
        t = next(x for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page")
        sid = (await c.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True}))["sessionId"]
        await c.send("Page.navigate", {"url": start}, sid)
        for _ in range(100):
            r = await c.send("Runtime.evaluate", {"expression": "document.readyState === 'complete' && "
                                                  "!!document.getElementById('help')", "returnByValue": True}, sid)
            if r.get("result", {}).get("value"):
                break
            await asyncio.sleep(0.1)
        t0 = time.monotonic()
        for typ in ("mousePressed", "mouseReleased"):
            await c.send("Input.dispatchMouseEvent", {"type": typ, "x": 20, "y": 20, "button": "left",
                                                      "clickCount": 1}, sid)
        while time.monotonic() - t0 < LIMIT + 5:
            pages = [x["url"] for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page"]
            if any(u.endswith("/help") for u in pages):
                return time.monotonic() - t0
            await asyncio.sleep(0.1)
        raise TimeoutError(f"no page at /help {LIMIT + 5:.0f} s after the click: {pages}")
    finally:
        await c.close()


@pytest.fixture(scope="module")
def site():
    s = Site()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def tapes(tmp_path_factory, site):
    """Each kind's two pages as a tape, written directly, so the replay tests don't depend on `record`."""
    sys.path.insert(0, os.path.join(HERE, "sites"))
    from driver import entry, har, write_tape
    root = tmp_path_factory.mktemp("tapes")
    return {k: write_tape(str(root / k), har(entry(url=f"{site.url}/k/{k}", body=home(k)),
                                             entry(url=site.url + "/help", body=HELP)), f"{site.url}/k/{k}")
            for k in KINDS}


def _help_entries(out):
    entries = json.loads((out / "tape.har").read_text())["log"]["entries"]
    return [e for e in entries if e["request"]["url"].endswith("/help")]


@pytest.mark.parametrize("kind", KINDS)
def test_record_logs_the_popups_first_request_itself(site, tmp_path, kind):
    """Logged by the recorder, not recovered from NetLog: the entry has no _tfFrom and nothing is unexplained."""
    out, took = tmp_path / "t", []

    async def until(port):
        took.append(await click_help(port, f"{site.url}/k/{kind}"))
        await asyncio.sleep(1)

    meta = asyncio.run(record(str(out), start_url=None, headless=True, until=until, log=lambda m: None))
    assert took[0] < LIMIT, f"the popup took {took[0]:.1f} s to start under record"
    helps = _help_entries(out)
    assert len(helps) == 1 and helps[0]["response"]["status"] == 200, helps
    assert "help" in helps[0]["response"]["content"]["text"] and helps[0].get("_tfFrom") is None, helps[0]
    assert meta["completeness"]["unexplained"] == 0, meta["completeness"]


@pytest.mark.parametrize("kind", KINDS)
def test_record_attach_logs_the_popups_first_request(site, tmp_path, kind):
    """--attach has no NetLog, so a request the recorder misses is lost without a word: it must not miss it."""
    prof, port = tempfile.mkdtemp(prefix="noopener-own-chrome-"), chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)
    out, took = tmp_path / "t", []

    async def until(_port):
        took.append(await click_help(port, f"{site.url}/k/{kind}"))
        await asyncio.sleep(1)

    try:
        asyncio.run(record(str(out), attach_port=port, until=until, log=lambda m: None))
    finally:
        asyncio.run(chrome.close(port, proc))
    assert took[0] < LIMIT, f"the popup took {took[0]:.1f} s to start under record --attach"
    helps = _help_entries(out)
    assert len(helps) == 1 and helps[0]["response"]["status"] == 200, helps


AGENT = """
import asyncio, os, sys
sys.path.insert(0, {tests!r})
from test_noopener_popup import click_help
print("POPUP_SECONDS", asyncio.run(click_help(int(os.environ["TRUMANFLOW_CDP_PORT"]), os.environ["TRUMANFLOW_START_URL"])),
      "help")
"""

PLAYWRIGHT_AGENT = """
import os, time
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b = p.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
    page = b.contexts[0].pages[0]
    page.goto(os.environ["TRUMANFLOW_START_URL"])
    t0 = time.monotonic()
    with page.expect_popup(timeout=15000) as pop:
        page.click("#help")
    pop.value.wait_for_load_state()
    print("POPUP_SECONDS", time.monotonic() - t0, pop.value.inner_text("#t"))
"""


def _popup_line(stdout):
    return next((ln.split() for ln in stdout.splitlines() if ln.startswith("POPUP_SECONDS")), None)


@pytest.mark.parametrize("agent", ["cdp", "playwright"])
@pytest.mark.parametrize("kind", KINDS)
def test_run_starts_the_popup_at_once(tapes, tmp_path, kind, agent):
    if agent == "playwright":
        pytest.importorskip("playwright.sync_api")
    report = tmp_path / "report.json"
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    code = AGENT.format(tests=HERE) if agent == "cdp" else PLAYWRIGHT_AGENT
    r = subprocess.run([sys.executable, "-m", "trumanflow", "run", tapes[kind], "--mode", "browser", "--quiet",
                        "--timeout", "90", "--report", str(report), "--", sys.executable, "-c", code],
                       env=env, capture_output=True, text=True, timeout=180)
    line = _popup_line(r.stdout)
    assert line and float(line[1]) < LIMIT and line[2:] == ["help"], (line, r.stdout[-800:], r.stderr[-800:])
    d = json.loads(report.read_text())
    assert d["verdict"] == "matched", d  # (Chrome's own favicon.ico isn't on the hand-written tape)


@pytest.mark.parametrize("agent", ["cdp", "playwright"])
@pytest.mark.parametrize("kind", KINDS)
def test_browser_attach_starts_the_popup_at_once(site, tapes, kind, agent):
    """`browser --attach` replays inside a Chrome the agent started; a popup opened there starts at once too."""
    if agent == "playwright":
        pytest.importorskip("playwright.sync_api")
    start = f"{site.url}/k/{kind}"
    prof, port = tempfile.mkdtemp(prefix="noopener-own-chrome-"), chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", tapes[kind], "--attach", str(port)],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for ln in p.stdout:
            if ln.startswith("Ctrl+C"):
                break
        if agent == "cdp":
            secs, text = asyncio.run(click_help(port, start)), "help"
        else:
            r = subprocess.run([sys.executable, "-c", PLAYWRIGHT_AGENT], capture_output=True, text=True, timeout=120,
                               env=dict(env, TRUMANFLOW_CDP_URL=f"http://127.0.0.1:{port}", TRUMANFLOW_START_URL=start))
            line = _popup_line(r.stdout)
            assert line, (r.stdout[-800:], r.stderr[-800:])
            secs, text = float(line[1]), " ".join(line[2:])
        assert secs < LIMIT and text == "help", (secs, text)
    finally:
        p.send_signal(signal.SIGINT)
        rest, _err = p.communicate(timeout=60)
        asyncio.run(chrome.close(port, proc))
    assert any(ln.strip().startswith("200 GET") and ln.rstrip().endswith("/help") for ln in rest.splitlines()), rest[-800:]
