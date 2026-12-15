# ruff: noqa: E501
"""QA attack round for woqsi/ops#172 (trumanflow 0.1.1): popups opened without an opener.

0.1.0 and the first 0.1.1 candidate stall a noopener popup about 30 s in replay and 60 s in record: trumanflow waited
for replies a paused noopener popup only sends once it runs. The fix writes the setup commands, waits at most 2 s,
resumes the target, then collects the replies. These attacks check that every popup kind opens fast on every path
(`run`, `run --attach`, `browser --attach`; Playwright and raw CDP), that `record` logs the popup's requests itself
(not recovered from NetLog), that popups in a row, popups that close themselves or open another popup, and a popup's
cross-site iframe and worker all still work, and the 2 s cap: a slow reply is still collected without a false
warning, and a command Chrome gets late lets nothing reach the network.

QA_HEADED=1 (Linux VM only, under Xvfb) runs the Chrome-launching cases headed. Never on the Mac (Akhil, 15 Dec).
Blocking = a wrong verdict, a safety escape, a crash, hang or wrong exit, or the fix not working.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SITES = os.path.join(os.path.dirname(HERE), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from atk import HAVE_CHROME  # noqa: E402
from contract_kit import tf  # noqa: E402
from driver import ROOT, agent_cmd, env  # noqa: E402
from popup_site import PopupSite  # noqa: E402

from trumanflow.chrome import find_chrome, free_port, is_up  # noqa: E402

pytestmark = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")

HEADED = os.environ.get("QA_HEADED") == "1"
if HEADED and sys.platform == "darwin":
    raise RuntimeError("QA_HEADED is for the Linux VM only: no visible Chrome on the Mac")
TF_ENV = {"TRUMANFLOW_TEST_CHROME": ""} if HEADED else {}  # the suite forces headless; headed runs lift that
HEAD_ARGS = ["--headed"] if HEADED else []
KINDS = ["link", "noreferrer", "script-noopener", "opener", "script"]
FAST_MS = 5000  # a popup opens within this; the old stall was 30 000 ms, the 2 s cap's worst case about 2000
HELP_TEXT = "Returns within 30 days."


# ---- helpers ---------------------------------------------------------------------------------------------------
class PlainChrome:
    """A Chrome trumanflow didn't start (for --attach): headless unless QA_HEADED."""

    def __init__(self, tmp):
        self.port = free_port()
        self.profile = tempfile.mkdtemp(dir=tmp)
        args = [find_chrome(), f"--remote-debugging-port={self.port}", f"--user-data-dir={self.profile}",
                "--no-first-run", "--no-default-browser-check", "--use-mock-keychain", "--password-store=basic"]
        if not HEADED:
            args.append("--headless=new")
        if sys.platform.startswith("linux") and (os.environ.get("CI") or os.geteuid() == 0):
            args.append("--no-sandbox")
        self.proc = subprocess.Popen([*args, "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            if is_up(self.port):
                return
            time.sleep(0.1)
        raise RuntimeError("plain Chrome did not open its debugging port")

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class Proxy:
    """tests/sites/cdp_delay_proxy.py in front of a Chrome."""

    def __init__(self, chrome_port: int, rules: dict, log_path: str):
        self.err = open(log_path, "w")
        self.proc = subprocess.Popen([sys.executable, os.path.join(SITES, "cdp_delay_proxy.py"), str(chrome_port),
                                      json.dumps(rules)], stdout=subprocess.PIPE, stderr=self.err, text=True)
        line = self.proc.stdout.readline()
        m = re.match(r"READY (\d+)", line)
        assert m, f"proxy did not start: {line!r}"
        self.port = int(m.group(1))

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)
        self.err.close()


def har_for(origin: str, pages: dict, help_body: str | None = None) -> dict:
    entries = []
    for path, (ctype, body) in pages.items():
        if path == "/help" and help_body is not None:
            body = help_body
        entries.append({"startedDateTime": "2026-12-15T00:00:00.000Z", "time": 1, "cache": {},
                        "timings": {"send": 0, "wait": 1, "receive": 0},
                        "request": {"method": "GET", "url": origin + path, "httpVersion": "HTTP/1.1", "headers": [],
                                    "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
                        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "cookies": [],
                                     "redirectURL": "", "headers": [{"name": "Content-Type", "value": f"{ctype}; charset=utf-8"}],
                                     "content": {"size": len(body), "mimeType": ctype, "text": body},
                                     "headersSize": -1, "bodySize": len(body)}})
    return {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "entries": entries}}


def make_tape(tmp, origin: str, help_body: str | None = None, port: int = 1):
    from popup_site import pages
    p = {k: v for k, v in pages(port).items() if k in ("/", "/help")}
    har = os.path.join(tmp, "flow.har")
    with open(har, "w") as f:
        json.dump(har_for(origin, p, help_body), f)
    tape, key = os.path.join(tmp, "tape"), os.path.join(tmp, "tape.key")
    r = tf("redact", "--key-file", key, har, tape, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    return tape, key


def agent(kind: str, mode: str, out: str, *more) -> list[str]:
    return agent_cmd("raw_popup_agent.py" if kind == "raw" else "pw_popup_agent.py", mode, out, *more)


def seen(path: str) -> dict:
    return json.load(open(path)) if os.path.exists(path) else {}


def report(path: str) -> dict:
    return json.load(open(path)) if os.path.exists(path) else {}


def record(out: str, person, *extra, timeout: float = 120) -> dict:
    """`trumanflow record` through the CLI (headless unless QA_HEADED), driven by `person(port)`; returns rc, output,
    the time the stop took and the tape."""
    shutil.rmtree(out, ignore_errors=True)
    args = [sys.executable, "-m", "trumanflow", "record", out, *([] if HEADED else ["--headless"]), *map(str, extra)]
    p = subprocess.Popen(args, env=env(**TF_ENV), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
    head, port = [], None
    deadline = time.time() + 60
    while time.time() < deadline:
        line = p.stdout.readline()
        if not line:
            break
        head.append(line)
        m = re.search(r"READY.*?port (\d+)", line)
        if m:
            port = int(m.group(1))
            break
    if port is None:
        p.kill()
        o, e = p.communicate()
        raise RuntimeError("record never printed READY:\n" + "".join(head) + o + e)
    try:
        person(port)
        time.sleep(1.0)
    finally:
        t = time.time()
        p.send_signal(signal.SIGINT)
        try:
            o, e = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            o, e = p.communicate()
    stop_s = time.time() - t
    har = json.load(open(os.path.join(out, "tape.har"))) if os.path.exists(os.path.join(out, "tape.har")) else None
    return {"rc": p.returncode, "stdout": "".join(head) + o, "stderr": e, "stop_s": stop_s, "har": har}


def logged(har: dict, host_path: str) -> list:
    """Tape entries for `host:port/path` (or `/path` on any host), each with whether the logger caught it."""
    hits = []
    for e in (har or {}).get("log", {}).get("entries", []):
        u = e["request"]["url"]
        if u.endswith(host_path) if host_path.startswith("/") else host_path in u:
            hits.append({"url": u, "status": e["response"]["status"], "netlog": "_tfFrom" in e})
    return hits


def unexplained(tape: str) -> list[int]:
    r = tf("check", tape, timeout=60)
    return [int(n) for n in re.findall(r"(\d+)\s+UNEXPLAINED", r.stdout)]


def raw_failures(tape: str) -> list[str]:
    path = os.path.join(tape, ".raw", "network.jsonl")
    if not os.path.exists(path):
        return ["no raw log (record --keep-raw?)"]
    return [ln[:200] for ln in open(path, encoding="utf-8") if re.search(r'"(network_enable_failed|setup_session_failed|task_error)"', ln)]


# ---- 1. every popup kind opens fast on every replay path, Playwright and raw CDP ----------------------------------
@pytest.fixture(scope="module")
def kinds_tape(tmp_path_factory):
    return make_tape(str(tmp_path_factory.mktemp("kinds")), "http://popup.test")


@pytest.mark.parametrize("kind", ["raw", "pw"])
@pytest.mark.parametrize("path", ["run", "run-attach", "browser-attach"])
@pytest.mark.parametrize("mode", KINDS)
def test_172_01_every_popup_kind_opens_fast(tmp_path, kinds_tape, kind, path, mode):
    """[blocking: the fix not working] The popup's text arrives within 5 s (0.1.0: about 30 s for the three
    noopener kinds), the verdict is MATCHED and the replay reports no error or warning."""
    if kind == "pw":
        pytest.importorskip("playwright")
    tape, key = kinds_tape
    out, rep = str(tmp_path / "seen.json"), str(tmp_path / "r.json")
    start = "http://popup.test/"
    chrome = PlainChrome(str(tmp_path)) if path != "run" else None
    try:
        if path in ("run", "run-attach"):
            attach = ["--attach", chrome.port] if chrome else []
            r = tf("run", tape, "--key-file", key, "--start-url", start, "--fail-on", "missed,off-script", "--report",
                   rep, "--quiet", *attach, *HEAD_ARGS, "--", *agent(kind, mode, out, 20), timeout=180, **TF_ENV)
            rc = r.returncode
            text = r.stdout[-1500:] + r.stderr[-1500:]
        else:
            p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", tape, "--key-file", key, "--attach",
                                  str(chrome.port), "--report", rep, "--quiet"], env=env(**TF_ENV),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
            lines = []
            for line in p.stdout:
                lines.append(line)
                if "Ctrl+C" in line:
                    break
            subprocess.run(agent(kind, mode, out, 20), env=env(TRUMANFLOW_CDP_URL=chrome.url,
                                                               TRUMANFLOW_START_URL=start), timeout=120)
            p.send_signal(signal.SIGINT)
            o, e = p.communicate(timeout=60)
            rc, text = p.returncode, "".join(lines) + o[-1500:] + e[-1500:]
    finally:
        if chrome:
            chrome.stop()
    s, d = seen(out), report(rep)
    print(mode, kind, path, s, d.get("replay_errors"))
    assert s.get("popup") == HELP_TEXT, f"{mode}/{kind}/{path}: {s}\n{text}"
    assert s["ms"] < FAST_MS, f"{mode}/{kind}/{path}: popup took {s['ms']} ms"
    assert d.get("replay_errors") == [], d.get("replay_errors")
    if path != "browser-attach":
        assert rc == 0 and d.get("verdict") == "matched", (rc, d.get("first_divergence"), text)


# ---- 2. record logs every popup request itself, and the replay of that recording matches --------------------------
SCENARIOS = {
    "kinds": ["/help"],
    "openers": ["/help"],
    "blob-worker": ["/blobw", "/api/w"],
    "row": ["/row/1", "/row/2", "/row/3"],
    "selfclose": ["/bye", "/help"],
    "nest": ["/nest/1", "/nest/2"],
    "frames": ["/frames", "/w.js", "/api/w", "localhost:{port}/framed", "localhost:{port}/api/f"],
    "frames-opener": ["/frames", "/w.js", "/api/w", "localhost:{port}/framed", "localhost:{port}/api/f"],
    "frames-direct": ["/frames", "/w.js", "/api/w", "localhost:{port}/framed", "localhost:{port}/api/f"],
}


WORKER_178 = pytest.mark.xfail(strict=True, reason="woqsi/ops#178: a dedicated worker's script is recorded with status 0 "
                               "(pre-existing since 0.1.0, not from the #172 fix); strict, so a fix turns this red")


@pytest.mark.parametrize("scenario", [pytest.param(s, marks=WORKER_178) if s.startswith("frames") else s for s in SCENARIOS])
def test_172_02_record_then_replay_popup_scenarios(tmp_path, scenario):
    """[blocking: a completeness miss or a wrong verdict] Playwright, as the person in `record`, runs a popup scenario
    on a live site: every popup request is in the tape, logged by the logger itself (not added from NetLog),
    `check` finds nothing unexplained and the raw log has no setup failure. Then the same scenario under `run`, with
    the site stopped: MATCHED, no replay error, every popup within 5 s."""
    pytest.importorskip("playwright")
    site = PopupSite().start()
    tape, key = str(tmp_path / "tape"), str(tmp_path / "tape.key")
    rec_out = str(tmp_path / "rec.json")

    def person(port):
        subprocess.run(agent_cmd("pw_popup_scenarios.py", scenario, rec_out),
                       env=env(TRUMANFLOW_CDP_URL=f"http://127.0.0.1:{port}", TRUMANFLOW_START_URL=site.url + "/"),
                       timeout=180)
    try:
        r = record(tape, person, "--key-file", key, "--keep-raw")
    finally:
        site.stop()
    rs = seen(rec_out)
    print("record", scenario, rs, "stop", round(r["stop_s"], 1))
    assert rs.get("steps") and all(st["ok"] for st in rs["steps"]), f"the person's steps failed in record: {rs}\n{r['stdout'][-1500:]}"
    for want in SCENARIOS[scenario]:
        want = want.format(port=site.port)
        hits = logged(r["har"], want)
        assert hits, f"{want} not in the tape: {[e['request']['url'] for e in r['har']['log']['entries']]}"
        assert all(h["status"] == 200 and not h["netlog"] for h in hits), f"{want}: {hits}"
    assert not any(unexplained(tape)), tf("check", tape).stdout
    assert raw_failures(tape) == []

    out, rep = str(tmp_path / "seen.json"), str(tmp_path / "r.json")
    rr = tf("run", tape, "--key-file", key, "--start-url", site.url + "/", "--fail-on", "missed,off-script", "--report",
            rep, "--quiet", *HEAD_ARGS, "--", *agent_cmd("pw_popup_scenarios.py", scenario, out), timeout=240, **TF_ENV)
    s, d = seen(out), report(rep)
    print("replay", scenario, s, d.get("replay_errors"), d.get("first_divergence"))
    assert s.get("steps") and all(st["ok"] for st in s["steps"]), f"{s}\n{rr.stdout[-2000:]}"
    assert all(st["ms"] < FAST_MS for st in s["steps"]), s
    assert d.get("replay_errors") == [], d.get("replay_errors")
    assert rr.returncode == 0 and d.get("verdict") == "matched", (rr.returncode, d.get("first_divergence"), rr.stdout[-2000:])


# ---- 3. the 2 s cap: slow replies, a reply that never comes, a command Chrome gets late --------------------------
def _capped_run(tmp_path, rules: dict, mode: str, idle: float = 0, origin: str = "http://popup.test", help_body=None):
    tape, key = make_tape(str(tmp_path), origin, help_body)
    chrome = PlainChrome(str(tmp_path))
    proxy = Proxy(chrome.port, rules, str(tmp_path / "proxy.log"))
    out, rep = str(tmp_path / "seen.json"), str(tmp_path / "r.json")
    try:
        r = tf("run", tape, "--key-file", key, "--start-url", origin + "/", "--fail-on", "missed,off-script",
               "--report", rep, "--quiet", "--attach", proxy.port, *HEAD_ARGS, "--",
               *agent("raw", mode, out, 20, idle or 3), timeout=240, QA_AGENT_CDP_URL=chrome.url, **TF_ENV)
    finally:
        proxy.stop()
        chrome.stop()
    held = open(tmp_path / "proxy.log").read()
    return r, seen(out), report(rep), held


@pytest.mark.parametrize("mode", ["link", "script-noopener", "opener"])
def test_172_03_slow_setup_replies_are_collected_without_a_warning(tmp_path, mode):
    """[blocking: the cap not working, or a false warning] Chrome answers Fetch.enable and Target.setAutoAttach on
    every target 2.5 s late, past the 2 s cap. The popup still opens within 5 s (the target resumes at the cap), the
    late replies are collected, and the run reports no warning. A raw-CDP agent that never resumes targets itself, so
    only trumanflow decides when the popup runs."""
    r, s, d, held = _capped_run(tmp_path, {"reply": {"Fetch.enable": 2.5, "Target.setAutoAttach": 2.5}}, mode)
    print(mode, s, d.get("replay_errors"), held.count("holding"))
    assert "holding reply to Fetch.enable" in held, "the proxy held nothing: the attack didn't run"
    assert s.get("popup") == HELP_TEXT and s["ms"] < FAST_MS, (s, r.stdout[-1500:])
    assert d.get("replay_errors") == [], d.get("replay_errors")
    assert r.returncode == 0 and d.get("verdict") == "matched", (r.returncode, d.get("first_divergence"))


def test_172_04_a_reply_that_never_comes_costs_2_s_not_30(tmp_path):
    """[blocking: a hang] Chrome never answers Fetch.enable on any target (held 60 s). The noopener popup opens within
    5 s, the run stays MATCHED (the browser-level net still answers from the tape), and the agent, connected 35 s
    more, shows what the run says about the missing reply once the 30 s collection gives up (logged, not asserted)."""
    r, s, d, held = _capped_run(tmp_path, {"reply": {"Fetch.enable": 60}}, "link", idle=35)
    print(s, d.get("replay_errors"))
    assert s.get("popup") == HELP_TEXT and s["ms"] < FAST_MS, (s, r.stdout[-1500:])
    assert r.returncode == 0 and d.get("verdict") == "matched", (r.returncode, d.get("first_divergence"), d.get("replay_errors"))
    assert all(e.get("severity") == "warning" for e in d.get("replay_errors") or []), d.get("replay_errors")


@pytest.mark.parametrize("mode", ["link", "script-noopener"])
def test_172_05_a_late_fetch_enable_lets_nothing_reach_the_network(tmp_path, mode):
    """[blocking: a safety escape] Against a Chrome on the real network (--attach), Chrome gets each target's
    Fetch.enable 3 s late, after the target has resumed at the 2 s cap. The popup's first request comes before the
    target's own interception is on, so only the browser-level net stands between it and the network. The tape points
    at a live sentinel site that serves a different page: the popup must show the tape's page and the sentinel must see
    no request at all."""
    site = PopupSite().start()
    try:
        r, s, d, held = _capped_run(tmp_path, {"command": {"Fetch.enable": 3}}, mode, origin=site.url,
                                    help_body="<!doctype html><p id=helptext>from the tape</p>")
    finally:
        site.stop()
    print(mode, s, site.hits, d.get("replay_errors"))
    assert "holding command Fetch.enable" in held, "the proxy held nothing: the attack didn't run"
    assert site.hits == [], f"requests reached the network: {site.hits}"
    assert s.get("popup") == "from the tape", s
    assert r.returncode == 0 and d.get("verdict") == "matched", (r.returncode, d.get("first_divergence"), d.get("replay_errors"))


def test_172_06_record_attach_with_slow_network_replies(tmp_path):
    """[blocking: a completeness miss] `record --attach` (no NetLog, so nothing else can catch a miss) where Chrome
    answers Network.enable and Page.enable on every target 10 s late. The popup opens within 5 s, its /help is in the
    tape from the logger, and the stop is timed (logged: a reply still pending at the stop waits for the drain)."""
    site = PopupSite().start()
    chrome = PlainChrome(str(tmp_path))
    proxy = Proxy(chrome.port, {"reply": {"Network.enable": 10, "Page.enable": 10}}, str(tmp_path / "proxy.log"))
    tape, key, out = str(tmp_path / "tape"), str(tmp_path / "tape.key"), str(tmp_path / "seen.json")

    def person(port):
        subprocess.run(agent("raw", "link", out, 20), env=env(TRUMANFLOW_CDP_URL=chrome.url,
                                                              TRUMANFLOW_START_URL=site.url + "/"), timeout=120)
    try:
        r = record(tape, person, "--attach", proxy.port, "--key-file", key, "--keep-raw")
    finally:
        proxy.stop()
        chrome.stop()
        site.stop()
    s = seen(out)
    hits = logged(r["har"], "/help")
    print(s, hits, "stop_s", round(r["stop_s"], 1), raw_failures(tape))
    assert "holding reply to Network.enable" in open(tmp_path / "proxy.log").read()
    assert s.get("popup") == HELP_TEXT and s["ms"] < FAST_MS, s
    assert hits and all(h["status"] == 200 and not h["netlog"] for h in hits), hits
    assert r["rc"] == 0, r["stdout"][-1500:] + r["stderr"][-1500:]
