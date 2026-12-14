"""Pre-release check: every trumanflow command and flag through the real CLI, against the demo shop in headless Chrome.

Run from the repo root (takes a few minutes; WORKDIR is wiped first):
    python scripts/cli_matrix.py /tmp/trumanflow-matrix
"""
import asyncio
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

REPO = os.getcwd()
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from agent import TEST_PASSWORD, flow  # noqa: E402
from demo_site import TEST_EMAIL, DemoSite  # noqa: E402
from helpers import set_start_url  # noqa: E402

from trumanflow import __version__, chrome  # noqa: E402
from trumanflow.cdp import CDP, browser_ws_url  # noqa: E402

W = sys.argv[1]
shutil.rmtree(W, ignore_errors=True)
os.makedirs(W)
ENV = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
PY = sys.executable
TF = [PY, "-m", "trumanflow"]
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  :: {detail[:600]}"), flush=True)


def tf(*args, timeout=120, env=None):
    r = subprocess.run(TF + list(args), env=env or ENV, capture_output=True, text=True, timeout=timeout, cwd=W)
    return Res(r)


class Res(tuple):
    def __new__(cls, r):
        o = super().__new__(cls, (r.returncode, r))
        o.returncode, o.stdout, o.stderr = r.returncode, r.stdout, r.stderr
        return o


def start(*args, env=None):
    return subprocess.Popen(TF + list(args), env=env or ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, cwd=W)


def read_until(p, pattern, timeout=40):
    buf = ""
    end = time.time() + timeout
    os.set_blocking(p.stdout.fileno(), False)
    while time.time() < end:
        try:
            chunk = p.stdout.read()
        except TypeError:
            chunk = None
        if chunk:
            buf += chunk
            m = re.search(pattern, buf)
            if m:
                return m, buf
        if p.poll() is not None:
            break
        time.sleep(0.1)
    return None, buf


def finish(p, sig=signal.SIGINT, timeout=60):
    if sig is not None:
        p.send_signal(sig)
    out, _ = p.communicate(timeout=timeout)
    return p.returncode, out or ""


site = DemoSite().start()
START = site.url + "/"


def drive(port, **kw):
    asyncio.run(flow(port, START, **kw))


def record_cli(name, *extra, close_browser=False):
    p = start("record", name, "--headless", *extra)
    m, buf = read_until(p, r"debugging port (\d+)")
    if not m:
        p.kill()
        return None, buf
    port = int(m.group(1))
    drive(port)
    time.sleep(1)
    if close_browser:
        async def close():
            c = await CDP.connect(browser_ws_url(port))
            try:
                await c.send("Browser.close", timeout=3)
            except Exception:
                pass
        asyncio.run(close())
        rc, out = finish(p, sig=None)
    else:
        rc, out = finish(p)
    return rc, buf + out


# ---- record -------------------------------------------------------------------------------------
rc, out = record_cli("shop", "--hash-secrets")  # its login password is compared, so --strict and any can pass (#55)
tape = os.path.join(W, "tapes", "shop")
check("record: exits 0 on Ctrl+C", rc == 0, out)
check("record: writes tape.har + trumanflow.json in tapes/", os.path.exists(os.path.join(tape, "tape.har"))
      and os.path.exists(os.path.join(tape, "trumanflow.json")), out)
check("record: prints COMPLETE", "COMPLETE: every difference is explained" in out, out)
check("record: prints redaction + clean scan", "Redacted:" in out and "scan: nothing found" in out, out)
check("record: says where the key went", "kept outside the tape" in out and "trumanflow key" in out, out)
side = json.load(open(os.path.join(tape, "trumanflow.json")))
check("record: trumanflow.json schema 1 with tape_id and scan counts", side.get("schema_version") == 1
      and side.get("tape_id") and side.get("scan") == {"high": 0, "medium": 0, "low": 0}, json.dumps(side)[:400])
check("record: prints the secrets warning", "Recordings can hold secrets" in out, out)
t = open(os.path.join(tape, "tape.har")).read()
check("record: no password/email/username in tape", TEST_PASSWORD not in t and TEST_EMAIL not in t and "demo-user" not in t)
check("record: raw deleted", not os.path.exists(os.path.join(tape, ".raw")))
check("record: permissions 700/600", oct(os.stat(tape).st_mode)[-3:] == "700"
      and oct(os.stat(os.path.join(tape, "tape.har")).st_mode)[-3:] == "600")
# the scripted agent opens START itself, so this recording has no --start-url: set it and reseal, as the sidecar's
# start_url is sealed (A7.5)
set_start_url(tape, START)

rc, out = tf("record", "shop", "--headless")
check("record: refuses to overwrite an existing tape (exit 2)", rc == 2 and "already holds a tape" in out.stderr,
      out.stderr)

rc, out = record_cli("raw", "--keep-raw", "--no-netlog", "--keep-field", "username")
raw = os.path.join(W, "tapes", "raw", ".raw")
check("record --keep-raw: raw kept, 700", os.path.isdir(raw) and oct(os.stat(raw).st_mode)[-3:] == "700", out)
check("record --keep-raw: network.jsonl 600", oct(os.stat(os.path.join(raw, "network.jsonl")).st_mode)[-3:] == "600")
check("record --no-netlog: completeness skipped", "Completeness check skipped" in out
      and not os.path.exists(os.path.join(raw, "netlog.json")), out)
t = open(os.path.join(W, "tapes", "raw", "tape.har")).read()
check("record --keep-field username: username kept, password not", "username=demo-user" in t and TEST_PASSWORD not in t)

rc, out = record_cli(os.path.join(W, "elsewhere", "noredact"), "--no-redact")
t = open(os.path.join(W, "elsewhere", "noredact", "tape.har")).read()
check("record path + --no-redact: secrets kept, warning shown", TEST_PASSWORD in t and "WARNING: --no-redact" in out, out)
rc, out = tf("scan", os.path.join(W, "elsewhere", "noredact"))
check("scan: finds secrets in unredacted tape (exit 1)", rc == 1 and "finding(s)" in out.stdout and "high" in out.stdout,
      out.stdout)
rc, out = tf("scan", os.path.join(W, "elsewhere", "noredact"), "--min-severity", "high", "--allow", ".")
check("scan --allow drops everything it matches (exit 0)", rc == 0, out.stdout)
rc, out = tf("scan", os.path.join(W, "elsewhere", "noredact"), "--allow", "(")
check("scan --allow bad regex -> clean exit 2", rc == 2 and "Traceback" not in out.stderr, out.stderr)
check("scan: never prints values", TEST_EMAIL not in out.stdout and TEST_PASSWORD not in out.stdout)
rc, out = tf("scan", os.path.join(W, "elsewhere", "noredact"), "--json")
check("scan --json: JSON list after summary", rc == 1 and '"kind"' in out.stdout, out.stdout[:300])
rc, out = tf("redact", os.path.join(W, "elsewhere", "noredact", "tape.har"), "fixed")
check("redact: unredacted tape becomes clean", rc == 0 and tf("scan", "fixed").returncode == 0, out.stdout + out.stderr)
check("redact: password gone", TEST_PASSWORD not in open(os.path.join(W, "fixed", "tape.har")).read())

rc, out = record_cli("closed", "--start-url", START, close_browser=True)
check("record: finishes when the user closes Chrome", rc == 0 and os.path.exists(os.path.join(W, "tapes", "closed", "tape.har")),
      out)
m2 = json.load(open(os.path.join(W, "tapes", "closed", "trumanflow.json")))
check("record --start-url: sidecar keeps start_url", m2.get("start_url") == START, json.dumps(m2)[:300])

# record --attach
prof = tempfile.mkdtemp()
aport = chrome.free_port()
proc = chrome.launch(prof, aport, headless=True)
p = start("record", "attached", "--attach", str(aport))
m, buf = read_until(p, r"READY")
drive(aport)
time.sleep(1)
rc, out = finish(p)
check("record --attach: tape written, no completeness", rc == 0 and "Completeness check skipped" in buf + out
      and os.path.exists(os.path.join(W, "tapes", "attached", "tape.har")), buf + out)
check("record --attach: leaves the user's Chrome running", proc.poll() is None and chrome.is_up(aport))
asyncio.run(chrome.close(aport, proc))
shutil.rmtree(prof, ignore_errors=True)

# ---- check ---------------------------------------------------------------------------------------
rc, out = tf("check", "tapes/shop")
check("check: COMPLETE, exit 0", rc == 0 and "COMPLETE" in out.stdout, out.stdout + out.stderr)
rc, out = tf("check", "tapes/shop/tape.har")
check("check: a tape's tape.har is the tape (its trumanflow.json counts)", rc in (0, 1) and "NetLog" in out.stdout,
      out.stdout + out.stderr)
os.makedirs(os.path.join(W, "loose"), exist_ok=True)
shutil.copy(os.path.join(W, "tapes", "shop", "tape.har"), os.path.join(W, "loose", "copy.har"))
rc, out = tf("check", os.path.join(W, "loose", "copy.har"))
check("check: a .har on its own exits 2 with a message", rc == 2 and "no trumanflow.json" in out.stderr, out.stderr)
rc, out = tf("check", "tapes/attached")
check("check: attach tape says no completeness, exit 0", rc == 0 and "no completeness" in out.stdout, out.stdout)

# ---- browser -------------------------------------------------------------------------------------
hits = len(site.hits)
bport = chrome.free_port()
p = start("browser", "tapes/shop", "--headless", "--port", str(bport), "--quiet", "--report", "b.json")
m, buf = read_until(p, r"Ctrl\+C")
check("browser: prints CDP endpoint and opens start URL", f"http://127.0.0.1:{bport}" in buf and "Opened" in buf, buf)
drive(bport)
rc, out = finish(p)
d = json.load(open(os.path.join(W, "b.json"))) if os.path.exists(os.path.join(W, "b.json")) else {}
check("browser: Ctrl+C prints MATCHED report, exit 0, writes --report", rc == 0 and "MATCHED" in out
      and d.get("verdict") == "matched" and d.get("schema_version") == 1, buf + out)
check("browser: real site untouched", len(site.hits) == hits, f"{len(site.hits) - hits} hits")

# browser not --quiet prints each request
bport = chrome.free_port()
p = start("browser", "tapes/shop", "--headless", "--port", str(bport))
read_until(p, r"Ctrl\+C")
drive(bport, wander=True)
rc, out = finish(p)
check("browser: verbose lines and off-script 404 shown, DIVERGED, exit 0", rc == 0 and "(not in replay)" in out
      and "OFF-SCRIPT" in out and "DIVERGED" in out,
      out[-800:])

# browser --attach into an agent's own Chrome
prof = tempfile.mkdtemp()
aport = chrome.free_port()
proc = chrome.launch(prof, aport, headless=True)
hits = len(site.hits)
p = start("browser", "tapes/shop", "--attach", str(aport), "--quiet")
_, abuf = read_until(p, r"Ctrl\+C")
drive(aport)
rc, out = finish(p)
check("browser --attach: agent's Chrome replays, MATCHED, warns", rc == 0 and "MATCHED" in out
      and "WARNING: --attach" in abuf, abuf + out)
check("browser --attach: real site untouched", len(site.hits) == hits, f"{len(site.hits) - hits} hits")
check("browser --attach: leaves the agent's Chrome running", chrome.is_up(aport))
asyncio.run(chrome.close(aport, proc))
shutil.rmtree(prof, ignore_errors=True)

# --passthrough: off-tape requests go out
hits = len(site.hits)
bport = chrome.free_port()
p = start("browser", "tapes/shop", "--headless", "--port", str(bport), "--passthrough", "--quiet")
read_until(p, r"Ctrl\+C")
drive(bport, wander=True)
rc, out = finish(p)
check("browser --passthrough: only the off-tape call reached the site", [h for h in site.hits[hits:]] == [("GET", "/api/admin")],
      str(site.hits[hits:]))
check("browser --passthrough: still reported off-script", "OFF-SCRIPT" in out and rc == 0, out[-500:])

# browser ends when Chrome is closed
bport = chrome.free_port()
p = start("browser", "tapes/shop", "--headless", "--port", str(bport), "--quiet")
read_until(p, r"Ctrl\+C")
asyncio.run(chrome.close(bport))
rc, out = finish(p, sig=None)
check("browser: ends with a report when Chrome closes", "Recorded steps" in out, out[-400:])

# ---- run -----------------------------------------------------------------------------------------
agent = [PY, os.path.join(REPO, "tests", "agent.py")]
rc, out = tf("run", "tapes/shop", "--quiet", "--strict", "--ignore-param", "_", "--report", "r.json", "--", *agent)
check("run (both modes) --strict --report: MATCHED exit 0", rc == 0 and "MATCHED" in out.stdout
      and "TRUMANFLOW_BASE_URL" in out.stdout and json.load(open(os.path.join(W, "r.json")))["verdict"] == "matched",
      out.stdout + out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--ignore", "/api/cart", "--fail-on", "any", "--", *agent, "--skip-cart")
check("run --ignore: ignored step not reported as missed", rc == 0 and "MATCHED" in out.stdout, out.stdout + out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--", *agent, "--skip-cart")
check("run: a skipped step DIVERGES with exit 0 and the --fail-on hint", rc == 0 and "DIVERGED" in out.stdout
      and "add --fail-on" in out.stderr, out.stdout + out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--fail-on", "missed", "--", *agent, "--skip-cart")
check("run --fail-on missed: exit 1, FAILED line", rc == 1 and "FAILED: diverged on missed" in out.stdout, out.stdout)
rc, out = tf("run", "tapes/shop", "--quiet", "--fail-on", "nonsense", "--", *agent)
check("run --fail-on bad kind -> clean exit 2", rc == 2 and "--fail-on" in out.stderr and "Traceback" not in out.stderr,
      out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--latency", "recorded", "--loose-query", "--background", "beacon",
             "--ignore-field", "qty", "--report", "r2.json", "--", *agent)
check("run --latency recorded --loose-query --background --ignore-field: MATCHED, latency in report", rc == 0
      and json.load(open(os.path.join(W, "r2.json")))["latency"] == "recorded", out.stdout + out.stderr)
rc, out = tf("key", "tapes/shop")
check("key: prints the 64-hex key, warns on stderr", rc == 0 and len(out.stdout.strip()) == 64 and "CI secret" in out.stderr,
      out.stderr)
key_hex = out.stdout.strip()
nokey = dict(ENV, TRUMANFLOW_KEY_DIR=os.path.join(W, "empty-keys"))
# #55 Option B: a login recorded without --hash-secrets can't pass --strict: its password isn't compared, and says so
set_start_url(os.path.join(W, "tapes", "raw"), START)
rc, out = tf("run", "tapes/raw", "--quiet", "--strict", "--", *agent)
check("run --strict on a login tape without --hash-secrets: exit 1, diverged on secrets",
      rc == 1 and "FAILED: diverged on secrets (--fail-on none, --strict)" in out.stdout.strip().splitlines()[-1], out.stdout + out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--strict", "--", *agent, env=nokey)
check("run --strict without a key -> exit 2 naming TRUMANFLOW_KEY", rc == 2 and "TRUMANFLOW_KEY" in out.stderr, out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--strict", "--report", "r3.json", "--", *agent,
             env=dict(nokey, TRUMANFLOW_KEY=key_hex))
check("run --strict with TRUMANFLOW_KEY: values checked, MATCHED", rc == 0
      and json.load(open(os.path.join(W, "r3.json")))["values_checked"] is True, out.stdout + out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--timeout", "3", "--", PY, "-c", "import time; time.sleep(30)")
check("run --timeout: kills agent, exit 2", rc == 2 and "timed out" in out.stderr, out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--", PY, "-c", "raise SystemExit(3)")
check("run: failing agent -> exit 2", rc == 2 and "exited with code 3" in out.stderr, out.stderr)
rc, out = tf("run", "tapes/shop", "--quiet", "--", "definitely-not-a-command-xyz")
check("run: missing agent command -> clean exit 2", rc == 2 and "Traceback" not in out.stderr, out.stderr[-600:])
rc, out = tf("run", "tapes/nope", "--", PY, "-c", "pass")
check("run: missing tape -> clean exit 2", rc == 2 and "Traceback" not in out.stderr, out.stderr)
rc, out = tf("run", "tapes/shop", "--", PY, "-c", "pass", env=dict(ENV, TRUMANFLOW_CHROME="/nope/chrome"))
check("run: Chrome not found -> clean exit 2", rc == 2 and "Chrome not found" in out.stderr, out.stderr)

# ---- run --fail-on folded (A4.1): a typing chain over HTTP replay --------------------------------------------------
from helpers import entry, har  # noqa: E402

TB = "https://typing.example.test"
typing = har(entry(url=TB + "/", body="<html></html>", rtype="Document"),
             entry(url=TB + "/api/s?q=laptop", body='{"q":"laptop"}', mime="application/json", rtype="Fetch"))
for i, e in enumerate(typing["log"]["entries"]):
    e["startedDateTime"] = f"2026-12-01T10:00:0{i * 3}.000Z"
with open(os.path.join(W, "typing.har"), "w") as f:
    json.dump(typing, f)
rc, out = tf("redact", "typing.har", "tapes/typing")
check("redact: a hand-made HAR for the typing checks", rc == 0, out.stdout + out.stderr)
typer = os.path.join(W, "typer.py")
with open(typer, "w") as f:
    f.write("import os,urllib.request as u,urllib.error as x\nb=os.environ['TRUMANFLOW_BASE_URL']\n"
            "def g(p):\n    try: u.urlopen(b+p)\n    except x.HTTPError: pass\n"
            "g('/')\nfor v in ('l','la','lap','laptop'): g('/api/s?q='+v)\n")
HINT = 'trumanflow: 3 reads were folded as typing (report "folded"); add folded to --fail-on to fail on them'
for kinds, want in (("missed,off-script,values", 0), ("none", 0), ("any", 1), ("folded", 1)):
    rc, out = tf("run", "tapes/typing", "--mode", "http", "--origin", TB, "--quiet", "--fail-on", kinds,
                 "--report", "rf.json", "--", PY, typer)
    last = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
    rep = json.load(open(os.path.join(W, "rf.json")))
    check(f"run --fail-on {kinds}: exit {want}, '3 reads folded as typing', folded listed, hint only when not failing",
          rc == want and "3 reads folded as typing" in last and len(rep.get("folded") or []) == 3
          and rep["verdict"] == "matched" and (HINT in out.stderr) == (want == 0)
          and (want == 0 or last.startswith("FAILED: diverged on folded")), out.stdout + out.stderr)

# ---- serve ---------------------------------------------------------------------------------------
sport = chrome.free_port()
p = start("serve", "tapes/shop", "--port", str(sport), "--origin", site.url, "--report", "s.json")
read_until(p, r"Ctrl\+C")
body = urllib.request.urlopen(f"http://127.0.0.1:{sport}/login", timeout=5).read().decode()
try:
    urllib.request.urlopen(f"http://127.0.0.1:{sport}/nope", timeout=5)
    nf = False
except urllib.error.HTTPError as e:
    nf = e.code == 404
rc, out = finish(p)
check("serve: serves recorded page, 404 for unknown, report on Ctrl+C", "csrf_token" in body and nf and "Recorded steps made:" in out
      and os.path.exists(os.path.join(W, "s.json")), out[-600:])

# ---- misc ----------------------------------------------------------------------------------------
rc, out = tf("--version")
check("--version", rc == 0 and out.stdout.strip() == f"trumanflow {__version__}", out.stdout)
for c in ("record", "browser", "serve", "run", "check", "scan", "redact", "key"):
    r = tf(c, "--help")
    check(f"{c} --help", r.returncode == 0 and "usage" in r.stdout, r.stderr)

site.stop()
bad = [r for r in results if not r[1]]
print(f"\n{len(results) - len(bad)}/{len(results)} passed")
for name, _, _detail in bad:
    print("FAILED:", name)
