"""The pass rule in real Chrome: ACs 3, 4, 11 (browser mode), 17, 19 and 22. Needs Chrome."""

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from helpers import entry, har, set_start_url

from trumanflow.cdp import CDP, browser_ws_url
from trumanflow.chrome import ChromeNotFound, find_chrome
from trumanflow.record import record

HERE = os.path.dirname(__file__)
REPO = os.path.join(HERE, "..")
EXAMPLE = os.path.join(REPO, "examples", "quotes-toscrape", "tape")
EXAMPLE_AGENT = os.path.join(REPO, "examples", "quotes-toscrape", "agent.py")

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False
pytestmark = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")


def tf(*args, env=None, timeout=180):
    e = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
    e.update(env or {})
    return subprocess.run([sys.executable, "-m", "trumanflow", *args], capture_output=True, text=True, timeout=timeout,
                          env=e, cwd=REPO)


# ---- AC 3, 4: the README example with --skip-login --------------------------------------------------------------
def test_ac3_skip_login_without_fail_on_exits_0_and_names_the_login_step(tmp_path):
    report = tmp_path / "r.json"
    r = tf("run", EXAMPLE, "--quiet", "--report", str(report), "--", sys.executable, EXAMPLE_AGENT, "--skip-login")
    d = json.loads(report.read_text())
    assert r.returncode == 0, r.stdout + r.stderr
    assert d["verdict"] == "diverged"
    fd = d["first_divergence"]
    assert fd["kind"] == "missed" and fd["expected"]["url"].endswith("/login"), fd
    assert r.stdout.strip().splitlines()[-1].endswith("(exit 0: --fail-on is none)")
    assert "trumanflow: add --fail-on to fail CI on this" in r.stderr


def test_ac4_skip_login_with_fail_on_any_exits_1(tmp_path):
    report = tmp_path / "r.json"
    r = tf("run", EXAMPLE, "--quiet", "--fail-on", "any", "--report", str(report), "--", sys.executable, EXAMPLE_AGENT,
           "--skip-login")
    d = json.loads(report.read_text())
    assert r.returncode == 1 and "missed" in d["failed_on"] and d["exit_code"] == 1


# ---- small local sites -----------------------------------------------------------------------------------------
class Site:
    """routes: path -> (delay seconds, content type, body)."""

    def __init__(self, routes):
        self.hits = []
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                site.hits.append(self.path)
                delay, ctype, body = routes.get(self.path.split("?")[0], (0, "text/plain", "nope"))
                time.sleep(delay)
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()


async def open_and_wait(port, url, wait):
    c = await CDP.connect(browser_ws_url(port))
    t = next(x for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page")
    sid = (await c.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True}))["sessionId"]
    await c.send("Page.navigate", {"url": url}, sid)
    await asyncio.sleep(wait)
    await c.close()


AGENT = """import asyncio, os, sys
sys.path.insert(0, {here!r})
from test_pass_rule_e2e import open_and_wait
asyncio.run(open_and_wait(int(os.environ['TRUMANFLOW_CDP_PORT']), os.environ['TRUMANFLOW_START_URL'], {wait}))
"""


def record_site(tmp_path, site, wait):
    out = tmp_path / "tape"

    async def until(port):
        await open_and_wait(port, site.url + "/", wait)
    asyncio.run(record(str(out), headless=True, until=until, log=lambda m: None))
    set_start_url(out, site.url + "/")  # resealed: the sidecar's start_url is sealed (A7.5)
    return out


def run_agent(tmp_path, tape, wait, *flags):
    agent = tmp_path / "agent.py"
    agent.write_text(AGENT.format(here=HERE, wait=wait))
    report = tmp_path / "r.json"
    r = tf("run", str(tape), "--mode", "browser", "--quiet", "--report", str(report), *flags, "--",
           sys.executable, str(agent))
    return r, json.loads(report.read_text())


# ---- AC 17: concurrent XHRs replay in any order ------------------------------------------------------------------
CONCURRENT = """<!doctype html><title>c</title><script>
for (const n of [1, 2, 3, 4]) fetch('/api/' + n).then(r => r.text());
</script>"""


def test_ac17_concurrent_xhrs_match_20_runs_in_a_row(tmp_path):
    site = Site({"/": (0, "text/html", CONCURRENT), **{f"/api/{n}": (0.05 * (5 - n), "application/json", f'{{"n":{n}}}')
                                                     for n in (1, 2, 3, 4)}})
    try:
        tape = record_site(tmp_path, site, 1.5)
        for i in range(20):
            r, d = run_agent(tmp_path, tape, 1.0, "--fail-on", "any")
            assert r.returncode == 0 and d["verdict"] == "matched", (i, d["first_divergence"])
    finally:
        site.stop()


# ---- AC 22: latency --------------------------------------------------------------------------------------------
LATENCY = """<!doctype html><title>l</title><script>
let pending = true;
fetch('/api/first').then(r => r.text()).then(() => { pending = false; });
setTimeout(() => { if (pending) fetch('/api/second').then(r => r.text()); }, 300);  // only while the first is pending
</script>"""


def test_ac22_latency_recorded_replays_a_latency_dependent_page(tmp_path):
    site = Site({"/": (0, "text/html", LATENCY), "/api/first": (0.8, "application/json", "{}"),
                 "/api/second": (0, "application/json", "{}")})
    try:
        tape = record_site(tmp_path, site, 2.0)
        _, fast = run_agent(tmp_path, tape, 2.0)
        assert [m["url"].rsplit("/", 1)[-1] for m in fast["missed"]] == ["second"]
        _, slow = run_agent(tmp_path, tape, 2.5, "--latency", "recorded")
        assert slow["missed"] == [] and slow["latency"] == "recorded", slow["first_divergence"]
    finally:
        site.stop()


# ---- AC 11 in browser mode ---------------------------------------------------------------------------------------
def test_ac11_browser_mode_query_must_match(tmp_path):
    base = "http://shop.example.test"
    h = har(entry(url=f"{base}/", body="<p>home</p>"), entry(url=f"{base}/list?page=1", body="<p>p1</p>"),
            entry(url=f"{base}/list?page=2", body="<p>p2</p>"))
    tape = tmp_path / "t"
    tape.mkdir()
    (tape / "tape.har").write_text(json.dumps(h))
    (tape / "trumanflow.json").write_text(json.dumps({"start_url": f"{base}/list?page=25"}))
    r, d = run_agent(tmp_path, tape, 1.0)
    assert d["off_script"][0]["reason"] == "query" and d["off_script"][0]["closest"].endswith("page=1")
    r, d = run_agent(tmp_path, tape, 1.0, "--loose-query")
    assert d["query_differences"] and not d["off_script"]


# ---- AC 19: replay errors ----------------------------------------------------------------------------------------
def test_ac19_fault_is_a_502_error_and_exit_3_bad_header_is_a_warning(tmp_path):
    base = "http://shop.example.test"
    page = entry(url=f"{base}/", body="<p>home</p><script>fetch('/api/x').then(r => document.title = r.status)</script>")
    api = entry(url=f"{base}/api/x", rtype="Fetch", mime="application/json", body="{}",
                resp_headers={"Content-Type": "application/json", "X-Bad\nInjected": "1"})
    tape = tmp_path / "t"
    tape.mkdir()
    (tape / "tape.har").write_text(json.dumps(har(page, api)))
    (tape / "trumanflow.json").write_text(json.dumps({"start_url": f"{base}/"}))
    t0 = time.time()
    r, d = run_agent(tmp_path, tape, 1.5)
    assert time.time() - t0 < 60
    assert r.returncode != 3 and [e["severity"] for e in d["replay_errors"]] == ["warning"], d["replay_errors"]
    assert next(c for c in d["calls"] if c["url"].endswith("/api/x"))["status"] == 200

    agent = tmp_path / "agent.py"
    agent.write_text(AGENT.format(here=HERE, wait=1.5))
    report = tmp_path / "r2.json"
    r = tf("run", str(tape), "--mode", "browser", "--quiet", "--report", str(report), "--", sys.executable, str(agent),
           env={"TRUMANFLOW_FAULT_URL": "/api/x"})
    d = json.loads(report.read_text())
    assert r.returncode == 3 and d["exit_code"] == 3
    assert [e["severity"] for e in d["replay_errors"]] == ["error"]
    assert "REPLAY ERROR" in r.stdout
