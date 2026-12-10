"""Helpers for tests/test_contract_*.py. Everything goes through the CLI, as a user would, so the tests depend
on the contract (flags, exit codes, report and sidecar fields), not on trumanflow's internals.

* Commands that don't launch Chrome can run with HOME set to a private temp dir (`home=`); commands that do
  launch Chrome get an explicit --key-file, so no test reads or writes the real ~/.trumanflow by accident.
* `record_cli` starts `trumanflow record ... --headless`, waits for its READY line, drives the browser with a
  scripted person, then stops it with Ctrl+C (SIGINT), as the README says.
"""

from __future__ import annotations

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

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from driver import ROOT, env  # noqa: E402

from trumanflow.chrome import ChromeNotFound, find_chrome  # noqa: E402

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False

needs_chrome = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")
SLOW = os.environ.get("TF_SLOW") == "1"
slow = pytest.mark.skipif(not SLOW, reason="slow: set TF_SLOW=1")
HOME = tempfile.mkdtemp(prefix="tf-qa-home-")


def tf_env(home: str | None = None, **extra) -> dict:
    """HOME is only swapped when the caller asks: Chrome on macOS stalls every request with a foreign HOME (its
    cookie store needs the user's Keychain). Commands that launch Chrome always get an explicit --key-file instead,
    so nothing is written under the real ~/.trumanflow."""
    e = env(**extra)
    if home:
        e["HOME"] = home
    if "TRUMANFLOW_KEY" not in extra:
        e.pop("TRUMANFLOW_KEY", None)
    return e


# Harness debugging only: QA_STRIP_FLAGS=1 drops the 0.1.0 contract's new flags, so the harness can be exercised
# against a build that predates them (every contract assertion still applies, and most will fail).
_STRIP_VALUE = {"--key-file", "--fail-on", "--latency", "--redact-field", "--ignore-field", "--background",
                "--min-severity", "--allow"}
_STRIP_BARE = {"--hash-secrets", "--loose-query", "--debug"}


def _strip(args: list) -> list:
    if os.environ.get("QA_STRIP_FLAGS") != "1":
        return args
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in _STRIP_VALUE:
            skip = True
            continue
        if a in _STRIP_BARE:
            continue
        out.append(a)
    return out


def tf(*args, home: str | None = None, timeout: float = 300, **extra) -> subprocess.CompletedProcess:
    args = list(map(str, args))
    if "--" in args:
        i = args.index("--")
        args = _strip(args[:i]) + args[i:]
    else:
        args = _strip(args)
    return subprocess.run([sys.executable, "-m", "trumanflow", *args], env=tf_env(home, **extra),
                          capture_output=True, text=True, timeout=timeout, cwd=ROOT)


# ---- record through the CLI --------------------------------------------------------------------------------------
def record_cli(out: str, person, *extra, home: str | None = None, timeout: float = 120) -> dict:
    """`person(port)` is an async function that drives the recording Chrome. Returns rc, stdout, stderr, meta, har."""
    shutil.rmtree(out, ignore_errors=True)
    p = subprocess.Popen([sys.executable, "-m", "trumanflow", "record", out, "--headless", *_strip(list(map(str, extra)))],
                         env=tf_env(home), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT)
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
        out_, err_ = p.communicate()
        raise RuntimeError("record never printed READY:\n" + "".join(head) + out_ + err_)
    try:
        asyncio.run(person(port))
        time.sleep(1.0)
    finally:
        p.send_signal(signal.SIGINT)
        try:
            out_, err_ = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            out_, err_ = p.communicate()
    res = {"rc": p.returncode, "stdout": "".join(head) + out_, "stderr": err_, "dir": out}
    res["meta"] = load_json(os.path.join(out, "trumanflow.json"))
    res["har"] = load_json(os.path.join(out, "tape.har"))
    return res


def load_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ---- run through the CLI -----------------------------------------------------------------------------------------
class Run:
    def __init__(self, cp: subprocess.CompletedProcess, report: dict | None, seen):
        self.rc, self.stdout, self.stderr = cp.returncode, cp.stdout, cp.stderr
        self.report, self.seen = report or {}, seen

    @property
    def last_line(self) -> str:
        lines = [x for x in self.stdout.strip().splitlines() if x.strip() and not x.startswith("report:")]
        return lines[-1] if lines else ""

    @property
    def fd(self) -> dict:
        return self.report.get("first_divergence") or {}

    def kinds(self) -> set:
        return set(self.report.get("failed_on") or [])

    def explain(self) -> str:
        r = {k: self.report.get(k) for k in ("verdict", "first_divergence", "missed", "off_script", "value_differences",
                                            "field_differences", "folded", "background", "values_checked",
                                            "values_skipped", "replay_errors", "exit_code")}
        return f"exit {self.rc}\n{json.dumps(r, indent=1, default=str)[:3000]}\nstdout tail:\n{self.stdout[-1200:]}" \
               f"\nstderr tail:\n{self.stderr[-1200:]}"


def run_cli(tape: str, agent: list, *extra, mode: str = "browser", home: str | None = None, tmp: str | None = None,
            timeout: float = 120, **envx) -> Run:
    tmp = tmp or tempfile.mkdtemp(prefix="tf-qa-run-")
    rep = os.path.join(tmp, "report.json")
    seen = os.path.join(tmp, "seen.json")
    agent = [a.replace("{seen}", seen) for a in map(str, agent)]
    cp = tf("run", tape, "--mode", mode, "--quiet", "--timeout", timeout, "--report", rep, *extra, "--", *agent,
            home=home, timeout=timeout + 180, **envx)
    return Run(cp, load_json(rep), load_json(seen))


def flow_agent(flow: str, variant: str = "agent") -> list:
    return [sys.executable, os.path.join(HERE, "flows.py"), flow, variant, "--out", "{seen}"]


def http_agent(script_path: str) -> list:
    return [sys.executable, os.path.join(HERE, "http_agent.py"), script_path, "--out", "{seen}"]


def fetch_agent(*args) -> list:
    return [sys.executable, os.path.join(HERE, "fetch_agent.py"), "--out", "{seen}", *map(str, args)]


def traceback_in(text: str) -> bool:
    return "Traceback (most recent call last)" in text


# ---- contract site tapes, recorded on demand and cached per test module ----------------------------------------
class Tapes:
    """Record each (flow, human-variant) of the contract site once, with its key in a private file."""

    def __init__(self, site, tmp: str):
        self.site, self.tmp, self.cache = site, tmp, {}

    def get(self, flow: str, human: str = "human", *extra) -> dict:
        k = (flow, human, extra)
        if k not in self.cache:
            import flows
            name = f"{flow}-{human}-{len(self.cache)}"
            key = os.path.join(self.tmp, name + ".key")
            seen = {}

            async def person(port):
                seen["human"] = await flows.run(port, self.site.url, flow, human)
            r = record_cli(os.path.join(self.tmp, name), person, "--key-file", key, *extra)
            r["key"], r["human_seen"] = key, seen.get("human")
            self.cache[k] = r
        return self.cache[k]

    def run(self, flow: str, variant: str, *extra, human: str = "human", key: bool = True, **kw) -> Run:
        t = self.get(flow, human)
        args = (["--key-file", t["key"]] if key else []) + list(extra)
        return run_cli(t["dir"], flow_agent(flow, variant), *args, SITE_BASE=self.site.url, **kw)


def field_names(items) -> list:
    """Field names from value_differences / field_differences / values_skipped entries, whatever their nesting."""
    out = []
    for it in items or []:
        if isinstance(it, str):
            out.append(it)
        elif isinstance(it, dict):
            for k in ("fields", "missing_fields", "extra_fields"):
                v = it.get(k)
                if isinstance(v, list):
                    out += [x if isinstance(x, str) else json.dumps(x) for x in v]
            if isinstance(it.get("field"), str):
                out.append(it["field"])
    return out


def has_field(names, name: str) -> bool:
    """True if a reported field path names `name` (exact, or as the last segment of a path like body.to or a[0])."""
    for n in names:
        last = re.split(r"[.\[\]/]+", n.strip("[]."))
        if n == name or name in [x for x in last if x]:
            return True
    return False


def count(v) -> int:
    if isinstance(v, bool) or v is None:
        return 0
    if isinstance(v, int):
        return v
    if isinstance(v, (list, tuple)):
        return len(v)
    if isinstance(v, dict):
        return sum(count(x) for x in v.values()) if v else 0
    return 0


# ---- woqsi/ops#76 (Product, 8 Dec): `any` includes `folded`; the README recipe doesn't ----------------------------------
RECIPE = ("--fail-on", "missed,off-script,values")
FOLDED_HINT = re.compile(r"trumanflow: (\d+) reads? (?:were|was) folded as typing \(report \"folded\"\); "
                         r"add folded to --fail-on to fail on them")


def folded_count(report: dict) -> int:
    return count((report or {}).get("folded"))


def recipe_then_any(do):
    """`do(*flags)` runs the agent. Under the README recipe the run must match; where reads folded, `--fail-on any`
    must then exit 1 with `folded` in failed_on (#76 point 5). Returns the recipe run."""
    r = do(*RECIPE)
    assert r.rc == 0 and r.report.get("verdict") == "matched", f"recipe flags: {r.explain()}"
    if folded_count(r.report) > 0:
        a = do("--fail-on", "any")
        assert a.rc == 1 and "folded" in (a.report.get("failed_on") or []), f"--fail-on any with folded reads: {a.explain()}"
    return r


# ---- #90 (Product decision, 8 Dec): agent-side folding is strict prefixes -------------------------------------------------
def strict_split(vals, on_tape) -> tuple[set, set]:
    """For one agent run (values in arrival order), the not-on-tape reads that fold under #90 and those that are
    off-script. A read folds when it is a proper prefix of an on-tape value read in the same run; the empty value
    folds only as the run's first member. (The caller makes sure the values form one run: 3+ members, each within
    2 s, or 2 within 100 ms.)"""
    tape_vals = [v for v in vals if v in on_tape]
    fold, off = set(), set()
    for i, v in enumerate(vals):
        if v in on_tape:
            continue
        ok = any(t != v and t.startswith(v) for t in tape_vals) and (v != "" or i == 0)
        (fold if ok else off).add(v)
    return fold, off - fold


def assert_strict(r, vals, on_tape, value_of):
    """#90 (AC 46): the run's not-on-tape reads split as `strict_split` says. Folded ones are listed in `folded`;
    the rest are `off-script` with reason `query`, none of them in `folded`."""
    fold, off = strict_split(vals, on_tape)
    got_fold = {value_of(f["url"]) for f in (r.report.get("folded") or [])}
    offs = [o for o in (r.report.get("off_script") or [])]
    got_off = {value_of(o["url"]) for o in offs}
    assert got_fold == fold, f"#90: folded {sorted(got_fold)}, expected {sorted(fold)}\n{r.explain()}"
    assert off <= got_off and not (off & got_fold), \
        f"#90: off-script {sorted(got_off)}, expected {sorted(off)}\n{r.explain()}"
    assert all(o.get("reason") == "query" for o in offs if value_of(o["url"]) in off), \
        f"#90: reason isn't query\n{r.explain()}"
    if off:
        assert r.rc == 1 or "off-script" not in " ".join(r.report.get("fail_on") or []), r.explain()


def qval(url: str) -> str:
    """The last query parameter's value, decoded: the box value in the typing tests."""
    from urllib.parse import unquote_plus  # the report writes spaces as `+`
    return unquote_plus(url.rsplit("=", 1)[1]) if "=" in url else ""
