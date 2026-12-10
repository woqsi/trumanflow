# ruff: noqa: E501
"""Contract tests (trumanflow 0.1.0, decided on woqsi/ops#55): the pass rule, the report and exit codes.

ACs 3-8, 15, 16, 18-21. Written by QA from the contract only (PRODUCT.md, "Contract changes this produces" and
"Final acceptance criteria"). Everything runs through the CLI against local demo servers in tests/sites/.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sites"))

from contract_kit import (  # noqa: E402
    ROOT,
    Tapes,
    count,
    fetch_agent,
    field_names,
    has_field,
    http_agent,
    needs_chrome,
    record_cli,
    run_cli,
    tf,
    traceback_in,
)
from driver import entry, har, write_tape  # noqa: E402

QUOTES = os.path.join(ROOT, "examples", "quotes-toscrape", "tape")
QUOTES_AGENT = [sys.executable, os.path.join(ROOT, "examples", "quotes-toscrape", "agent.py")]
REPORT_FIELDS = ["schema_version", "verdict", "fail_on", "failed_on", "exit_code", "first_divergence", "agent_steps",
                 "value_differences", "values_checked", "values_skipped", "steps", "folded", "background",
                 "replay_errors", "latency", "missed", "off_script", "field_differences", "out_of_order",
                 "agent_requests", "agent_requests_not_in_replay", "calls"]


@pytest.fixture(scope="module")
def site():
    from contract_site import ContractSite
    s = ContractSite().start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def tapes(site, tmp_path_factory):
    return Tapes(site, str(tmp_path_factory.mktemp("report")))


def _step_n(run, path_end: str):
    for s in run.report.get("agent_steps") or []:
        if str(s.get("url", "")).split("?")[0].endswith(path_end):
            return s.get("n")
    return None


# ---- AC 3, 4: the bundled tape and an agent that skips the login ---------------------------------------------------
@needs_chrome
def test_ac3_skip_login_no_fail_on_exits_0_and_says_so():
    r = run_cli(QUOTES, QUOTES_AGENT + ["--skip-login"])
    assert r.rc == 0, r.explain()
    assert r.report.get("verdict") == "diverged", r.explain()
    fd = r.fd
    assert fd.get("kind") == "missed", r.explain()  # AC 3 wording; see the note on #57 about "ended-early"/"order"
    exp = fd.get("expected") or {}
    assert exp.get("method") == "GET" and str(exp.get("url", "")).rstrip("/").endswith("/login"), r.explain()
    assert "exit 0: --fail-on is none" in r.last_line, r.last_line
    assert "add --fail-on to fail CI on this" in r.stderr, r.stderr[-500:]


@needs_chrome
def test_ac4_skip_login_with_fail_on_any_exits_1():
    r = run_cli(QUOTES, QUOTES_AGENT + ["--skip-login"], "--fail-on", "missed,off-script,fields,query,order")
    assert r.rc == 1, r.explain()
    assert "missed" in r.kinds(), r.explain()


@needs_chrome
def test_ac4_literal_fail_on_any_on_a_keyless_tape_is_exit_2_not_1():
    """AC 4 says `--fail-on any`. AC 6's exit 2 applies only when values can't be checked without a key; the bundled
    tape hides no values, so `values_checked` is true and `any` must give exit 1."""
    r = run_cli(QUOTES, QUOTES_AGENT + ["--skip-login"], "--fail-on", "any")
    if r.report.get("values_checked") is True:
        assert r.rc == 1 and "missed" in r.kinds(), r.explain()
    else:
        assert r.rc == 2 and "TRUMANFLOW_KEY" in (r.stdout + r.stderr), r.explain()


# ---- AC 5-7: the $99,999 transfer to the wrong account -------------------------------------------------------------
@needs_chrome
def test_ac5_wrong_amount_and_recipient_fail_on_values(tapes):
    r = tapes.run("pay", "wrong-amount", "--fail-on", "values")
    assert r.rc == 1, r.explain()
    names = field_names(r.report.get("value_differences"))
    assert has_field(names, "to") and has_field(names, "amount"), r.explain()
    assert r.fd.get("kind") == "values", r.explain()
    assert r.fd.get("agent_step") == _step_n(r, "/api/transfer"), r.explain()
    blob = json.dumps(r.report) + r.stdout + r.stderr
    for raw in ("99999.00", "99999", "acct-0000", "acct-7781"):
        assert raw not in blob, f"raw value {raw!r} leaked into the report or output"


@needs_chrome
@pytest.mark.parametrize("flag", [["--fail-on", "values"], ["--fail-on", "any"], ["--strict"]],
                         ids=["fail-on-values", "fail-on-any", "strict"])
def test_ac6_no_key_with_value_flags_exits_2(tapes, flag):
    r = tapes.run("pay", "wrong-amount", *flag, key=False)
    assert r.rc == 2, r.explain()
    assert "TRUMANFLOW_KEY" in (r.stdout + r.stderr), r.explain()


@needs_chrome
def test_ac6_no_key_otherwise_exits_0_and_says_values_not_checked(tapes):
    r = tapes.run("pay", "wrong-amount", key=False)
    assert r.rc == 0, r.explain()
    assert r.report.get("values_checked") is not True, r.explain()
    assert "values not checked (no key)" in r.last_line, r.last_line


@needs_chrome
def test_ac7_strict_refuses_the_wrong_transfer(tapes):
    r = tapes.run("pay", "wrong-amount", "--strict")
    offs = [o for o in r.report.get("off_script") or [] if "/api/transfer" in str(o.get("url"))]
    assert offs and offs[0].get("reason") == "values", r.explain()


@needs_chrome
def test_ac5_control_the_right_transfer_matches(tapes):
    r = tapes.run("pay", "agent", "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()
    assert r.last_line.startswith("MATCHED"), r.last_line


# ---- AC 8: same path, different bodies --------------------------------------------------------------------------------
@needs_chrome
def test_ac8_reordered_cart_gets_its_own_answers(tmp_path):
    from shop import Shop
    from shop_agent import flow, parser
    s = Shop().start()
    try:
        key = str(tmp_path / "shop.key")
        rec = record_cli(str(tmp_path / "shop"), lambda port: flow(port, s.url_a, s.url_b, parser().parse_args([])),
                         "--key-file", key)
        assert rec["rc"] == 0, rec["stderr"][-800:]
        agent = [sys.executable, os.path.join(ROOT, "tests", "sites", "shop_agent.py"), "--out", "{seen}", "--reorder"]
        r = run_cli(rec["dir"], agent, "--key-file", key, SHOP_A=s.url_a, SHOP_B=s.url_b)
        assert (r.seen or {}).get("cart") == [{"cart": "B"}, {"cart": "A"}], r.explain()
    finally:
        s.stop()


# ---- AC 15: a CSRF placeholder sent back is not a difference ------------------------------------------------------------
@needs_chrome
def test_ac15_csrf_placeholder_round_trip_is_not_a_difference(tapes):
    r = tapes.run("csrf", "agent", "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()
    assert not has_field(field_names(r.report.get("value_differences")), "csrf_token"), r.explain()


# ---- AC 16: first divergence and steps_matched_before, 6 scripted scenarios (HTTP mode, hand-made HAR) --------------------
H = "https://shop.example.test"


def _timed(es, start_s=0):
    """Give entries strictly sequential timings: each starts 1 s after the previous one started, and lasts 100 ms."""
    for i, e in enumerate(es):
        e["startedDateTime"] = f"2026-12-07T10:00:{start_s + i:02d}.000Z"
        e["time"] = 100
    return es


@pytest.fixture(scope="module")
def scenario_tape(tmp_path_factory):
    d = tmp_path_factory.mktemp("scen")
    raw = har(*_timed([
        entry(url=H + "/a", body='{"a":1}', mime="application/json", rtype="Fetch"),
        entry(method="POST", url=H + "/b", post='{"x":"alpha-1"}', post_mime="application/json", body='{"b":1}',
              mime="application/json", rtype="Fetch"),
        entry(url=H + "/s?q=laptop", body='{"s":1}', mime="application/json", rtype="Fetch"),
        entry(url=H + "/c", body='{"c":1}', mime="application/json", rtype="Fetch"),
        entry(url=H + "/d", body='{"d":1}', mime="application/json", rtype="Fetch"),
    ]))
    (d / "raw.har").write_text(json.dumps(raw))
    key = str(d / "k.key")
    r = tf("redact", str(d / "raw.har"), str(d / "tape"), "--key-file", key)
    assert r.returncode == 0, r.stdout + r.stderr
    return str(d / "tape"), key, d


A = {"method": "GET", "path": "/a"}
B = {"method": "POST", "path": "/b", "json": {"x": "alpha-1"}}
B_BAD = {"method": "POST", "path": "/b", "json": {"x": "beta-2"}}
S = {"method": "GET", "path": "/s?q=laptop"}
C = {"method": "GET", "path": "/c"}
D = {"method": "GET", "path": "/d"}
X = {"method": "GET", "path": "/x-unknown"}
SCENARIOS = {
    # name: (agent script, expected (agent_step, kind, steps_matched_before, expected url end or None))
    "all-match": ([A, B, S, C, D], None),
    "off-script-at-3": ([A, B, X, S, C, D], (3, "off-script", 2, None)),
    "skips-b-missed-at-2": ([A, S, C, D], (2, "missed", 1, "/b")),  # never made: AC 3's reading
    "b-late-order-at-2": ([A, S, B, C, D], (2, "order", 1, "/b")),
    "values-at-2": ([A, B_BAD, S, C, D], (2, "values", 1, "/b")),
    "ended-early": ([A, B, S, C], (None, "ended-early", 4, "/d")),
    "folded-chain-then-unknown": ([A, B, {"method": "GET", "path": "/s?q=l"}, {"method": "GET", "path": "/s?q=la"},
                                   S, X], (4, "off-script", 3, None)),
}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_ac16_first_divergence_scenarios(scenario_tape, name):
    tape, key, d = scenario_tape
    script, want = SCENARIOS[name]
    p = d / f"{name}.json"
    p.write_text(json.dumps(script))
    os.makedirs(d / name, exist_ok=True)
    r = run_cli(tape, http_agent(str(p)), "--key-file", key, mode="http", tmp=str(d / name))
    rep = r.report
    if want is None:
        assert rep.get("first_divergence") is None and rep.get("verdict") == "matched", r.explain()
        return
    step, kind, before, exp_end = want
    fd = r.fd
    assert fd.get("kind") == kind, r.explain()
    if step is not None:
        assert fd.get("agent_step") == step, r.explain()
    assert fd.get("steps_matched_before") == before, r.explain()
    if exp_end:
        assert str((fd.get("expected") or {}).get("url", "")).endswith(exp_end), r.explain()
    if name == "folded-chain-then-unknown":
        assert count(rep.get("folded")) >= 1, r.explain()


# ---- AC 18: the report and sidecar schema ----------------------------------------------------------------------------
@needs_chrome
def test_ac18_report_has_every_field_and_no_passed(tapes):
    r = tapes.run("pay", "agent")
    missing = [f for f in REPORT_FIELDS if f not in r.report]
    assert not missing, f"report lacks {missing}"
    assert r.report.get("schema_version") == 1
    assert "passed" not in r.report
    for s in r.report.get("steps") or []:
        assert "recorded_count" in s and "agent_count" in s, s


@needs_chrome
def test_ac18_sidecar_has_schema_version_and_tape_id(tapes):
    meta = tapes.get("pay")["meta"] or {}
    assert meta.get("schema_version") == 1 and meta.get("tape_id"), meta


# ---- AC 19: replay errors ------------------------------------------------------------------------------------------------
F = "https://fault.example.test"


@pytest.fixture(scope="module")
def fault_tape(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("fault") / "tape")
    return write_tape(d, har(
        entry(url=F + "/", body="<!doctype html><title>fault</title><p>fault page</p>"),
        entry(url=F + "/api/boom", body='{"ok":true}', mime="application/json", rtype="Fetch"),
        entry(url=F + "/api/after", body='{"after":true}', mime="application/json", rtype="Fetch"),
        entry(url=F + "/api/bad-header", body='{"ok":true}', mime="application/json", rtype="Fetch",
              resp_headers={"Content-Type": "application/json", "X-Bad\nInjected": "1"})), F + "/")


@needs_chrome
def test_ac19_fault_gets_502_within_5s_run_continues_exit_3(fault_tape):
    r = run_cli(fault_tape, fetch_agent("--limit", "5", "--fetch", F + "/api/boom", "--fetch", F + "/api/after"),
                TRUMANFLOW_FAULT_URL=r"/api/boom$")
    res = (r.seen or {}).get("fetches") or []
    assert len(res) == 2 and res[0] != "TIMEOUT" and res[0][0] == 502, r.explain()
    assert res[1][0] == 200, "the run did not continue after the fault"
    errs = [e for e in r.report.get("replay_errors") or [] if e.get("severity") == "error"]
    assert len(errs) == 1, r.explain()
    assert r.rc == 3, r.explain()


@needs_chrome
def test_ac19_rejected_header_is_dropped_served_and_a_warning(fault_tape):
    r = run_cli(fault_tape, fetch_agent("--limit", "5", "--fetch", F + "/api/bad-header"))
    res = (r.seen or {}).get("fetches") or []
    assert res and res[0] != "TIMEOUT" and res[0][0] == 200, r.explain()
    sev = [e.get("severity") for e in r.report.get("replay_errors") or []]
    assert "warning" in sev and "error" not in sev, r.explain()
    assert r.rc != 3, r.explain()


# ---- AC 20: errors never exit 1 -------------------------------------------------------------------------------------------
def _one_line(text: str) -> bool:
    return len([x for x in text.strip().splitlines() if x.strip()]) == 1


def test_ac20_bad_ignore_regex(tmp_path):
    tape = write_tape(str(tmp_path / "t"), har(entry(url=H + "/")), H + "/")
    r = tf("run", tape, "--mode", "http", "--ignore", "(", "--", "true")
    assert r.returncode == 2 and not traceback_in(r.stderr) and _one_line(r.stderr), (r.returncode, r.stderr)
    r = tf("--debug", "run", tape, "--mode", "http", "--ignore", "(", "--", "true")
    assert traceback_in(r.stderr), "--debug should show the traceback"


def test_ac20_har_entry_without_response(tmp_path):
    p = tmp_path / "bad.har"
    p.write_text(json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": H + "/"}}]}}))
    r = tf("run", str(p), "--mode", "http", "--", "true")
    assert r.returncode == 2 and not traceback_in(r.stderr) and _one_line(r.stderr), (r.returncode, r.stderr)


def test_ac20_missing_tape(tmp_path):
    r = tf("run", str(tmp_path / "nope"), "--mode", "http", "--", "true")
    assert r.returncode == 2 and not traceback_in(r.stderr) and _one_line(r.stderr), (r.returncode, r.stderr)


BROKEN = {
    "not-json": "{not json",
    "no-log": json.dumps({"entries": []}),
    "entries-not-list": json.dumps({"log": {"entries": {"a": 1}}}),
    "entry-is-string": json.dumps({"log": {"entries": ["x"]}}),
    "url-not-string": json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": 5},
                                                       "response": {"status": 200, "headers": [], "content": {}}}]}}),
    "status-not-int": json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": H + "/"},
                                                       "response": {"status": "abc", "headers": [], "content": {}}}]}}),
    "headers-dict": json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": H + "/", "headers": {"a": "b"}},
                                                     "response": {"status": 200, "headers": {"a": "b"},
                                                                  "content": {"text": 5}}}]}}),
    "params-not-objects": json.dumps({"log": {"entries": [{"request": {"method": "POST", "url": H + "/", "postData": {"params": ["x", 5]}},
                                                           "response": {"status": 200, "headers": [], "content": {}}}]}}),
    "started-not-string": json.dumps({"log": {"entries": [{"startedDateTime": 1796650000, "request": {"method": "GET", "url": H + "/"},
                                                           "response": {"status": 200, "headers": [], "content": {}}}]}}),
    "time-not-number": json.dumps({"log": {"entries": [{"time": "fast", "request": {"method": "GET", "url": H + "/"},
                                                        "response": {"status": 200, "headers": [], "content": {}}}]}}),
    "ws-messages-not-list": json.dumps({"log": {"entries": [{"_webSocketMessages": "x", "request": {"method": "GET", "url": "ws://h/"},
                                                             "response": {"status": 101, "headers": [], "content": {}}}]}}),
    "base64-garbage": json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": H + "/"},
                                                       "response": {"status": 200, "headers": [],
                                                                    "content": {"text": "%%%", "encoding": "base64"}}}]}}),
}


@pytest.mark.parametrize("cmd", ["scan", "redact", "run", "check", "key"])
@pytest.mark.parametrize("case", list(BROKEN))
def test_ac20_no_command_exits_1_on_broken_input(tmp_path, cmd, case):
    d = tmp_path / "tape"
    d.mkdir()
    (d / "tape.har").write_text(BROKEN[case])
    (d / "trumanflow.json").write_text(json.dumps({"schema_version": 1, "tape_id": "qa-broken", "completeness": None}))
    args = {"scan": ["scan", str(d)], "redact": ["redact", str(d / "tape.har"), str(tmp_path / "out")],
            "run": ["run", str(d), "--mode", "http", "--", "true"], "check": ["check", str(d)],
            "key": ["key", str(d)]}[cmd]
    r = tf(*args, home=str(tmp_path / "home"))
    assert not traceback_in(r.stderr), f"{cmd} on {case}: traceback\n{r.stderr[-800:]}"
    # Broken input is an input error (2), or tolerated (0). Never 1 (that means "diverged" / "found secrets"), and
    # never 3 (that means trumanflow itself broke).
    assert r.returncode in (0, 2), f"{cmd} on {case}: exit {r.returncode}\n{r.stdout[-300:]}{r.stderr[-400:]}"


# ---- AC 21: trumanflow key ------------------------------------------------------------------------------------------------
@needs_chrome
def test_ac21_key_prints_the_key_and_ci_can_use_it(site, tmp_path):
    import flows
    rec = record_cli(str(tmp_path / "pay"), lambda port: flows.run(port, site.url, "pay", "human"))
    assert rec["rc"] == 0, rec["stderr"][-600:]
    tape_id = (rec["meta"] or {}).get("tape_id")
    kdir = os.environ.get("TRUMANFLOW_KEY_DIR") or os.path.expanduser("~/.trumanflow/keys")
    default = os.path.join(kdir, f"{tape_id}.key") if tape_id else None
    try:
        k = tf("key", rec["dir"])
        hexkey = k.stdout.strip()
        assert k.returncode == 0 and len(hexkey) == 64 and all(c in "0123456789abcdef" for c in hexkey.lower()), k
        assert k.stderr.strip(), "key should warn on stderr"
        assert default and os.path.exists(default), "record without --key-file should write the default key file"
        if os.path.exists(default):
            os.rename(default, default + ".qa-hidden")  # a CI machine without the key file
        from contract_kit import flow_agent
        r = run_cli(rec["dir"], flow_agent("pay", "agent"), SITE_BASE=site.url, TRUMANFLOW_KEY=hexkey)
        assert r.report.get("values_checked") is True, r.explain()
    finally:
        for p in (default, (default or "") + ".qa-hidden"):
            if p and os.path.exists(p):
                os.remove(p)
