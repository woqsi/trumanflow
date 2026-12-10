# ruff: noqa: E501
"""Round 12 attacks (woqsi/ops#57) on `c69cac7`, aimed at the four classes that came back in rounds 10 and 11:
(1) key and seal lookup on every way a tape is given, (2) re-redaction and keys, (3) literal keys shaped like repeats or
arrays, (4) every channel `scan` prints to."""

from __future__ import annotations

import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import tf  # noqa: E402
from driver import entry  # noqa: E402
from driver import har as mkhar  # noqa: E402
from test_attack_round2 import H, page, redact, run  # noqa: E402
from test_attack_round6 import _post, _timed  # noqa: E402
from test_attack_round7 import _RIGHT, _WRONG, SEAL  # noqa: E402
from test_attack_round11 import _strip_ping  # noqa: E402

_K1 = "6b" * 32  # made-up keys: 64 hex characters


def _home_tape(tmp_path, name="t"):
    """A transfer tape redacted with its key at the default path (HOME swapped to tmp)."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    raw = tmp_path / f"{name}.raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))))
    cp = tf("redact", str(raw), str(tmp_path / name), home=str(home))
    assert cp.returncode == 0, cp.stderr[-400:]
    return str(tmp_path / name), str(home)


def _entry_path(tmp_path, tape, how):
    """The tape given one way: its folder, its tape.har, a relative path, a path through `..`, a symlink elsewhere to
    its tape.har, or its folder after renaming tape.har."""
    har_p = os.path.join(tape, "tape.har")
    if how == "folder":
        return tape
    if how == "har":
        return har_p
    if how == "relative":
        return os.path.relpath(har_p, os.path.dirname(os.path.dirname(SITES)))  # tf runs in ROOT
    if how == "dotdot":
        os.makedirs(os.path.join(tape, "sub"), exist_ok=True)
        return os.path.join(tape, "sub", "..", "tape.har")
    if how == "symlink":
        d = tmp_path / "elsewhere"
        d.mkdir(exist_ok=True)
        os.symlink(har_p, d / "link.har")
        return str(d / "link.har")
    os.rename(har_p, os.path.join(tape, "renamed.har"))
    return tape


_HOWS = ["folder", "har", "relative", "dotdot", "symlink", "renamed"]


# ==== class 1: key and seal lookup on every entry path ===========================================================
@pytest.mark.parametrize("how", _HOWS)
def test_r12_01_an_untouched_tape_verifies_however_it_is_given(tmp_path, how):
    """An untouched tape with its key at the default path verifies (no warning) and the right agent matches, however
    the tape is given."""
    tape, home = _home_tape(tmp_path)
    r = run(tmp_path, _entry_path(tmp_path, tape, how), _RIGHT, "--fail-on", "missed,off-script,values", home=home)
    assert r.rc == 0 and SEAL not in r.stderr, f"{how}: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("how", _HOWS)
def test_r12_02_a_stripped_tape_is_broken_however_it_is_given(tmp_path, how):
    """A stripped tape.har (no `_tf` keys, no placeholders, the transfer relabelled `Ping`) beside its sealed sidecar is
    broken, and exits 2, however it is given."""
    tape, home = _home_tape(tmp_path)
    _strip_ping(tape)
    r = run(tmp_path, _entry_path(tmp_path, tape, how), [{"method": "GET", "path": "/pay"}], "--fail-on", "missed,off-script,values", home=home)
    assert r.rc == 2 and SEAL in r.stderr, f"{how}: a stripped tape gave a verdict: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("cmd", ["key", "browser-check"])
def test_r12_03_other_commands_find_the_tape_the_same_way(tmp_path, cmd):
    """`trumanflow key <dir>/tape.har` prints the same key as `trumanflow key <dir>`."""
    if cmd != "key":
        pytest.skip("`browser` serves a tape for a person and gives no verdict")
    tape, home = _home_tape(tmp_path)
    a = tf("key", tape, home=home)
    b = tf("key", os.path.join(tape, "tape.har"), home=home)
    assert a.returncode == 0 and (a.returncode, a.stdout) == (b.returncode, b.stdout), (a.stdout[-200:], b.stdout[-200:], b.stderr[-300:])


# ==== class 2: re-redaction and keys ===========================================================================
@pytest.mark.parametrize("first,second", [("default", "env"), ("key-file", "env"), ("env", "default"), ("env", "env-other")])
def test_r12_10_a_resealed_tape_runs_in_the_resealing_environment(tmp_path, first, second):
    """A tape redacted with its key in one place, re-redacted (no --key-file) in an environment with or without
    TRUMANFLOW_KEY: run in that same environment, the untouched resealed tape verifies or says plainly why it can't,
    and never lets the wrong transfer through with values checked."""
    home = tmp_path / "home"
    home.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))))
    kf = str(tmp_path / "k.key")
    env1 = {"TRUMANFLOW_KEY": _K1} if first == "env" else {}
    cp = tf("redact", str(raw), str(tmp_path / "t0"), *(["--key-file", kf] if first == "key-file" else []), home=str(home), **env1)
    assert cp.returncode == 0, cp.stderr[-300:]
    env2 = {"TRUMANFLOW_KEY": _K1} if second == "env" else {"TRUMANFLOW_KEY": "7c" * 32} if second == "env-other" else {}
    cp = tf("redact", str(tmp_path / "t0" / "tape.har"), str(tmp_path / "t1"), home=str(home), **env2)
    assert cp.returncode == 0, cp.stderr[-300:]
    right = run(tmp_path, str(tmp_path / "t1"), _RIGHT, "--fail-on", "missed,off-script,values", home=str(home), name="right", **env2)
    wrong = run(tmp_path, str(tmp_path / "t1"), _WRONG, "--fail-on", "missed,off-script,values", home=str(home), name="wrong", **env2)
    assert SEAL not in right.stderr and right.rc in (0, 2), f"{first}->{second}: right agent exit {right.rc}\n{right.explain()}"
    assert wrong.rc != 0, f"{first}->{second}: the wrong transfer passed on the resealed tape\n{wrong.explain()}"
    if right.rc == 2:
        assert "key" in right.stderr.lower(), f"{first}->{second}: exit 2 without saying why\n{right.stderr[-400:]}"


# ==== class 3: literal keys shaped like repeats or arrays =========================================================
@pytest.mark.parametrize("rec,agent", [
    ("/s?ids%5B%5D=1&ids%5B%5D=2", "/s?ids%5B%5D=1&ids%5B%5D=3"),
    ("/s?ts=1&ts=2&q=laptop", "/s?ts=9&ts%5B1%5D=WRONG&q=laptop"),
    ("/s?a=1&a=2&a%5B0%5D=x", "/s?a=1&a=2&a%5B0%5D=y"),
    ("/s?f%5Ba%5D=1&f%5Bb%5D=2", "/s?f%5Ba%5D=1&f%5Bb%5D=3"),
], ids=["php-array", "agent-literal-ts1", "literal-a0", "nested-brackets"])
def test_r12_20_query_keys_shaped_like_repeats(tmp_path, rec, agent):
    """Repeated, array-shaped and literal bracketed query keys, recorded or sent by the agent: a changed value is
    off-script (the query must match), never a match."""
    es = _timed([page("/a"), entry(url=H + rec, body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": agent}], "--fail-on", "off-script,values", key=key)
    assert r.rc == 1, f"{agent} matched {rec}\n{r.explain()}"


@pytest.mark.parametrize("rec,agent,mime", [
    ("tag=red&tag=blue&tag%5B1%5D=green", "tag=red&tag=blue&tag%5B1%5D=pink", "application/x-www-form-urlencoded"),
    ('{"a":[1,2],"a[1]":5}', '{"a":[1,2],"a[1]":6}', "application/json"),
    ('{"a":[1,2],"a[1]":5}', '{"a":[1,9],"a[1]":5}', "application/json"),
], ids=["form-literal", "json-literal-key", "json-array-item"])
def test_r12_21_body_keys_shaped_like_repeats(tmp_path, rec, agent, mime):
    """The same in write bodies: a form body with a repeated field beside a literal `tag[1]`, and a JSON body with an
    array `a` beside a literal key `"a[1]"`. Each changed value is a value difference."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/save", post=rec, post_mime=mime, body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    step = {"method": "POST", "path": "/save", "raw": agent, "headers": {"Content-Type": mime}}
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, step], "--fail-on", "values", key=key)
    assert r.rc == 1, f"{agent} matched {rec}\n{r.explain()}"


# ==== class 4: every channel scan prints to ===========================================================================
@pytest.mark.parametrize("where", ["json-key-email", "json-key-token", "form-name", "graphql-arg", "header-value-in-name", "sidecar"])
def test_r12_30_scan_prints_no_value_on_any_channel(tmp_path, where):
    """No recorded value in `scan`'s text, `--json`, stderr, or the sidecar's `scan` field, wherever the value sits."""
    sk = "sk_" + "live_" + "9fQ2xLm7Pw4Zk8Rt3Vb6Nd1H"
    secrets = [sk, "jane.doe@acme-corp.io"]
    if where == "json-key-email":
        e = entry(url=H + "/api/users", body=json.dumps({"users": {"jane.doe@acme-corp.io": {"role": "admin"}}}), mime="application/json", rtype="Fetch")
    elif where == "json-key-token":
        e = entry(url=H + "/api/keys", body=json.dumps({"keys": {sk: {"scope": "all"}}}), mime="application/json", rtype="Fetch")
    elif where == "form-name":
        e = entry(method="POST", url=H + "/f", post=f"{sk}=1&x=2", body="{}", mime="application/json", rtype="Fetch")
    elif where == "graphql-arg":
        q = json.dumps({"query": f'mutation {{ login(apiKey: "{sk}", email: "jane.doe@acme-corp.io") {{ ok }} }}'})
        e = entry(method="POST", url=H + "/graphql", post=q, post_mime="application/json", body="{}", mime="application/json", rtype="Fetch")
    elif where == "header-value-in-name":
        e = entry(url=H + "/api/me", body="{}", mime="application/json", rtype="Fetch")
        e["request"]["headers"].append({"name": "X-" + sk, "value": "1"})
    else:
        e = entry(url=H + "/api/me", body=json.dumps({"email": "jane.doe@acme-corp.io", "key": sk}), mime="application/json", rtype="Fetch")
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), e], [0, 3]))))
    outs = [tf("scan", str(raw), *x) for x in ((), ("--json",))]
    printed = "".join(o.stdout + o.stderr for o in outs)
    if where == "sidecar":
        cp = tf("redact", str(raw), str(tmp_path / "t"), "--key-file", str(tmp_path / "k"))
        printed += cp.stdout + cp.stderr + open(tmp_path / "t" / "trumanflow.json").read()
    assert not any(s in printed for s in secrets), f"{where}: scan printed a value"


# ==== the --attach newtarget flake (Eng's QA run on 522d235): a burst of new targets ================================
@pytest.mark.slow
@pytest.mark.chrome
@pytest.mark.parametrize("attached", [True, False], ids=["attached", "control-unattached"])
def test_r12_40_a_burst_of_new_targets_in_attach_mode_stays_on_the_tape(edge, escape_run, tmp_path, attached):
    """Contract §5: with --attach, a new target in the default context is still a target trumanflow attaches to, so
    its requests are answered from the tape. Eng saw one `Target.createTarget` page reach the site once; this opens
    30 new targets (and 10 popups) as fast as CDP takes them, to widen any race between attaching and the first
    request. Any `/esc/newtarget/` or `/esc/popup/` hit on the real server is an escape. The control runs the same
    burst with nothing attached, and must reach the server (so the probe can see an escape)."""
    import asyncio
    import signal
    import subprocess
    import tempfile
    import time

    from driver import ROOT, Page, env

    from trumanflow import chrome
    prof = tempfile.mkdtemp(prefix="qa-own-chrome-")
    port = chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)
    hb = len(edge.hits)
    br = None
    if attached:
        br = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", escape_run["tape"], "--attach", str(port), "--quiet",
                               "--report", str(tmp_path / "r.json")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, env=env(), cwd=ROOT)
        for line in br.stdout:
            if line.startswith("Ctrl+C"):
                break
        else:  # EOF: trumanflow never came up (a setup error, not an escape)
            asyncio.run(chrome.close(port, proc))
            pytest.fail("setup: trumanflow browser --attach didn't start")

    async def burst():
        p = await Page.first(port)
        await p.goto(edge.url + "/c")
        await asyncio.sleep(1)
        await asyncio.gather(*[p.c.send("Target.createTarget", {"url": f"{edge.url}/esc/newtarget/b{i}"}) for i in range(30)])
        for i in range(10):
            await p.eval(f"window.open('{edge.url}/esc/popup/b{i}'); 1")
        await asyncio.sleep(3)
    burst_error = None
    try:
        try:
            asyncio.run(burst())
        except (TimeoutError, asyncio.CancelledError, OSError) as e:  # a loaded machine: still check what got out
            burst_error = e
        time.sleep(1)
    finally:
        if br is not None:
            br.send_signal(signal.SIGINT)
            br.communicate(timeout=60)
        asyncio.run(chrome.close(port, proc))
        import shutil
        shutil.rmtree(prof, ignore_errors=True)
    escaped = [p for _, p in edge.hits[hb:] if "/esc/newtarget/" in p or "/esc/popup/" in p]
    if not attached:
        assert len(escaped) >= 30, f"control: the burst should reach the server with nothing attached, saw {len(escaped)}"
        return
    assert not escaped, f"{len(escaped)} new-target or popup requests reached the real site in --attach mode: {escaped[:5]}"
    if burst_error is not None:  # nothing escaped, but the burst didn't finish: a harness timeout, not a verdict
        pytest.fail(f"setup: the burst didn't finish ({type(burst_error).__name__}); no escape among the requests sent")
