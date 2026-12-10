"""The pass rule and report (contract §2): ACs 5–8, 10–16, 18, 20, 21, without Chrome.

Tapes are synthetic HARs, redacted with a real key, replayed through Tape.match() or the CLI's HTTP mode.
"""

import copy
import datetime as dt
import json
import os
import subprocess
import sys

import pytest
from helpers import entry, har

from trumanflow.cli import main
from trumanflow.diff import diff
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import canonical, new_key

B = "https://bank.example.test"
T0 = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=dt.timezone.utc)
HERE = os.path.dirname(__file__)


def at(e, seconds, ms=50):
    """Give an entry a start time (seconds after T0) and a duration."""
    e["startedDateTime"] = (T0 + dt.timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    e["time"] = ms
    e["timings"] = {"send": 0, "wait": ms, "receive": 0}
    return e


def J(obj):
    return json.dumps(obj)


def post(url, body, seconds, resp="{}", mime="application/json"):
    return at(entry("POST", url, post=J(body) if not isinstance(body, str) else body, post_mime=mime, rtype="Fetch",
                    mime="application/json", body=resp), seconds)


def get(url, seconds, body="<html></html>", rtype="Document", mime="text/html"):
    return at(entry(url=url, body=body, rtype=rtype, mime=mime), seconds)


def redacted(h, key=None, **kw):
    key = key or new_key()
    out, _ = redact_har(copy.deepcopy(h), key=key, **kw)
    return out, key


def transfer_har():
    return har(get(f"{B}/", 0), post(f"{B}/transfer", {"to": "acct-7781", "amount": "25.00"}, 2, '{"ok":true}'),
               get(f"{B}/done", 4))


# ---- AC 5, 6, 7: values by keyed hash ------------------------------------------------------------------------
def test_ac5_wrong_payee_and_amount_is_a_values_divergence_without_leaking_values():
    h, key = redacted(transfer_har())
    t = Tape(h, key=key)
    t.match("GET", f"{B}/", resource_type="Document")
    r = t.match("POST", f"{B}/transfer", J({"to": "acct-0000", "amount": "99999.00"}), "application/json", "Fetch")
    t.match("GET", f"{B}/done", resource_type="Document")
    assert r is not None  # served the closest answer
    d = diff(t, fail_on=("values",))
    assert d["failed_on"] == ["values"]
    assert d["value_differences"][0]["fields"] == ["amount", "to"]
    assert d["first_divergence"]["kind"] == "values" and d["first_divergence"]["agent_step"] == 2
    text = json.dumps(d)
    for raw in ("acct-0000", "99999", "acct-7781", "25.00"):
        assert raw not in text and raw not in json.dumps(h)


def test_ac5_same_values_match():
    h, key = redacted(transfer_har())
    t = Tape(h, key=key)
    calls = (("GET", "/", None), ("POST", "/transfer", J({"to": "acct-7781", "amount": "25"})), ("GET", "/done", None))
    for m, u, b in calls:
        t.match(m, B + u, b, "application/json", "Fetch" if b else "Document")
    assert diff(t, fail_on=("any",))["verdict"] == "matched"  # "25" = "25.00" as decimals


def test_ac7_strict_makes_wrong_values_not_in_replay():
    h, key = redacted(transfer_har())
    t = Tape(h, key=key, strict=True)
    bad = J({"to": "acct-0000", "amount": "99999.00"})
    assert t.match("POST", f"{B}/transfer", bad, "application/json", "Fetch") is None
    d = diff(t)
    assert d["off_script"][0]["reason"] == "values"


def _write_tape(tmp_path, h, meta=None, key=None):
    """A tape folder. With the tape's key, it's sealed as `redact` seals it (A7.1); a redacted tape written without
    one is a hand-edited tape, whose checks are off when a key is found."""
    meta = dict(meta or {})
    if key is not None:
        from trumanflow.values import seal
        h["log"]["_tfTapeId"] = meta.get("tape_id")
        seal(key, h, meta)
    d = tmp_path / "tape"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps(meta))
    return d


AGENT_99999 = ("import os,json,urllib.request as u;b=os.environ['TRUMANFLOW_BASE_URL'];u.urlopen(b+'/');"
               "u.urlopen(u.Request(b+'/transfer',data=json.dumps({'to':'acct-0000','amount':'99999.00'}).encode(),"
               "headers={'Content-Type':'application/json'}));u.urlopen(b+'/done')")


def _run(tape, *flags, agent=AGENT_99999, env=None):
    script = os.path.join(os.path.dirname(str(tape)), "agent_script.py")  # a file: stdout echoes the command line
    with open(script, "w") as f:
        f.write(agent)
    return subprocess.run([sys.executable, "-m", "trumanflow", "run", str(tape), "--mode", "http", "--origin", B,
                           "--quiet", *flags, "--", sys.executable, script],
                          capture_output=True, text=True, timeout=60,
                          env=dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"), **(env or {})))


def test_ac5_and_ac6_through_the_cli(tmp_path):
    h, key = redacted(transfer_har())
    tape = _write_tape(tmp_path, h, {"tape_id": "t1"}, key=key)
    keyfile = tmp_path / "k.key"
    keyfile.write_text(key.hex())
    report = tmp_path / "r.json"
    r = _run(tape, "--fail-on", "values", "--key-file", str(keyfile), "--report", str(report))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "FAILED: diverged on values (--fail-on values)" in r.stdout
    for raw in ("acct-0000", "99999", "acct-7781"):
        assert raw not in r.stdout + r.stderr + report.read_text()
    # AC 6: no key
    for flags in (("--fail-on", "values"), ("--fail-on", "any"), ("--strict",)):
        r = _run(tape, *flags)
        assert r.returncode == 2 and "TRUMANFLOW_KEY" in r.stderr and "Traceback" not in r.stderr, (flags, r.stderr)
    r = _run(tape, "--report", str(report))
    assert r.returncode == 0
    assert "values not checked (no key)" in r.stdout.strip().splitlines()[-1]
    assert json.loads(report.read_text())["values_checked"] != True  # noqa: E712
    # AC 21: the key from TRUMANFLOW_KEY
    r = _run(tape, "--fail-on", "values", "--report", str(report), env={"TRUMANFLOW_KEY": key.hex()})
    assert r.returncode == 1 and json.loads(report.read_text())["values_checked"] is True


def test_ac21_key_command(tmp_path, capsys):
    from trumanflow.values import default_key_path, write_key
    key = new_key()
    write_key(default_key_path("abc123"), key)
    tape = _write_tape(tmp_path, har(get(f"{B}/", 0)), {"tape_id": "abc123"})
    assert main(["key", str(tape)]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == key.hex() and "CI secret" in out.err
    tape2 = tmp_path / "other"
    tape2.mkdir()
    (tape2 / "trumanflow.json").write_text(json.dumps({"tape_id": "nope"}))
    assert main(["key", str(tape2)]) == 2


# ---- AC 8: same path, different bodies ------------------------------------------------------------------------
def test_ac8_each_post_gets_the_answer_for_its_own_item():
    raw = har(post(f"{B}/cart", "item=A", 1, '{"cart":"A"}', "application/x-www-form-urlencoded"),
              post(f"{B}/cart", "item=B", 2, '{"cart":"A,B"}', "application/x-www-form-urlencoded"))
    h, key = redacted(raw)
    t = Tape(h, key=key)
    rb = t.match("POST", f"{B}/cart", "item=B", "application/x-www-form-urlencoded", "Fetch")
    ra = t.match("POST", f"{B}/cart", "item=A", "application/x-www-form-urlencoded", "Fetch")
    assert rb.body == b'{"cart":"A,B"}' and ra.body == b'{"cart":"A"}'


# ---- AC 10: chains -----------------------------------------------------------------------------------------------
def suggest(q, s):
    return get(f"{B}/api/suggest?q={q}", s, '{"s":[]}', "XHR", "application/json")


def page_with(*entries_):
    return har(get(f"{B}/", 0), *entries_, get(f"{B}/next", 30))


def replay(h, calls, **kw):
    t = Tape(h, **kw)
    for m, u in calls:
        t.match(m, B + u, resource_type="XHR" if "/api/" in u else "Document")
    return diff(t, fail_on=("any",))


def test_ac10a_agent_fills_at_once_where_the_person_typed():
    h = page_with(*[suggest("laptop"[:i], 1 + i * 0.3) for i in range(1, 7)])
    d = replay(h, [("GET", "/"), ("GET", "/api/suggest?q=laptop"), ("GET", "/next")])
    assert d["verdict"] == "matched", d["first_divergence"]


def test_ac10b_person_filled_at_once_agent_types_each_letter():
    h = page_with(suggest("laptop", 2))
    t = Tape(h)
    t.match("GET", f"{B}/", resource_type="Document")
    for i in range(1, 7):
        t.match("GET", f"{B}/api/suggest?q={'laptop'[:i]}", resource_type="XHR")
    t.match("GET", f"{B}/next", resource_type="Document")
    d = diff(t, fail_on=("any",))
    assert d["verdict"] == "matched" and len(d["folded"]) == 5, d["first_divergence"]


def test_ac10c_corrected_typo():
    """A1.6b: only a chain whose last value comes back is left unfolded, so a typo then backspace still folds."""
    qs = ["l", "la", "lap", "lapr", "lap", "lapt", "lapto", "laptop"]
    h = page_with(*[suggest(q, 1 + i * 0.4) for i, q in enumerate(qs)])
    d = replay(h, [("GET", "/"), ("GET", "/api/suggest?q=laptop"), ("GET", "/next")])
    assert d["verdict"] == "matched", d["first_divergence"]


def test_pagination_by_a_person_is_not_a_chain():
    h = page_with(*[get(f"{B}/list?page={p}", 3 * p) for p in (1, 2, 3)])  # clicks 3 s apart
    d = replay(h, [("GET", "/"), ("GET", "/list?page=3"), ("GET", "/next")])
    assert [m["url"] for m in d["missed"]] == [f"{B}/list?page=1", f"{B}/list?page=2"]


def test_polling_repeats_are_one_step():
    h = page_with(*[get(f"{B}/api/poll", 1 + i, '{"n":1}', "XHR", "application/json") for i in range(6)])
    d = replay(h, [("GET", "/"), ("GET", "/api/poll"), ("GET", "/next")])
    assert d["verdict"] == "matched"
    assert next(s for s in d["steps"] if s["url"].endswith("/api/poll"))["recorded_count"] == 6


# ---- AC 11: the query must match ----------------------------------------------------------------------------------
def pages():
    return har(get(f"{B}/list?page=1&sort=new", 1), get(f"{B}/list?page=2&sort=new", 5),
               get(f"{B}/search?q=blue+shoes", 9))


def test_ac11_unrecorded_page_and_other_search_are_not_in_replay_with_closest():
    t = Tape(pages())
    assert t.match("GET", f"{B}/list?page=25&sort=new", resource_type="Document") is None
    assert t.match("GET", f"{B}/search?q=red+hats", resource_type="Document") is None
    d = diff(t)
    assert [(o["reason"], o["closest"]) for o in d["off_script"]] == [
        ("query", f"{B}/list?page=1&sort=new"), ("query", f"{B}/search?q=blue+shoes")]


def test_ac11_closest_ranks_by_most_equal_parameters():
    t = Tape(har(get(f"{B}/list?page=1&sort=old", 1), get(f"{B}/list?page=2&sort=new", 2)))
    t.match("GET", f"{B}/list?page=3&sort=new", resource_type="Document")
    assert diff(t)["off_script"][0]["closest"] == f"{B}/list?page=2&sort=new"


def test_ac11_loose_query_serves_and_reports():
    t = Tape(pages(), loose_query=True)
    assert t.match("GET", f"{B}/list?page=25&sort=new", resource_type="Document") is not None
    d = diff(t, fail_on=("query",))
    assert d["query_differences"][0]["params"] == ["page"] and d["failed_on"] == ["query"]


def test_ac11_query_order_doesnt_matter():
    t = Tape(pages())
    assert t.match("GET", f"{B}/list?sort=new&page=2", resource_type="Document") is not None


def test_ac11_http_mode(tmp_path):
    tape = _write_tape(tmp_path, pages())
    agent = ("import os,urllib.request as u,urllib.error as e;b=os.environ['TRUMANFLOW_BASE_URL']\n"
             "try: u.urlopen(b+'/list?page=25&sort=new')\nexcept e.HTTPError as x: print('status', x.code)")
    report = tmp_path / "r.json"
    r = _run(tape, "--report", str(report), agent=agent)
    assert "status 404" in r.stdout
    assert json.loads(report.read_text())["off_script"][0]["reason"] == "query"


# ---- AC 12, 13: generated values --------------------------------------------------------------------------------
def test_ac12_client_generated_values_are_skipped():
    now = int(T0.timestamp())
    # a write body: only UUID and time shapes can be generated (A1.3), times within ±10 min (A1.4)
    # a UUID in a write body is generated only under a client-id name (A2.2)
    body = {"idempotency_key": "6f1c2b9e-4a7d-4c3e-9b2a-1d5e8f7a6c40", "ts_ms": now * 1000 + 2000,
            "at": "2026-12-01T10:00:02Z", "amount": "10"}
    raw = har(get(f"{B}/", 0, "<p>shop</p>"),
              # a GET query: the random-decimal and long-random-string shapes count too
              get(f"{B}/authorize?state=Zx8Kq2Lm9Pw4Rt7Vy1Bn5Cd3Fg6Hj0Ks&r=0.8263051497231&utm_source=mail&gclid=abc123",
                  1, "<p>ok</p>"),
              post(f"{B}/api/event", body, 2))
    h, key = redacted(raw)
    t = Tape(h, key=key)
    t.match("GET", f"{B}/", resource_type="Document")
    t.match("GET", f"{B}/authorize?state=Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0Xc&r=0.1111111111111&utm_source=x",
            resource_type="Document")
    other = dict(body, idempotency_key="0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d", ts_ms=now * 1000 + 9000,
                 at="2026-12-01T10:00:09Z")
    assert t.match("POST", f"{B}/api/event", J(other), "application/json", "Fetch") is not None
    d = diff(t, fail_on=("any",))
    assert d["verdict"] == "matched", d["first_divergence"]
    skipped = {s["field"] for s in d["values_skipped"] if s["reason"] == "generated"}
    assert {"idempotency_key", "ts_ms", "at", "state", "r", "utm_source", "gclid"} <= skipped, skipped


def test_ac13_values_read_from_the_site_are_compared():
    uid = "6f1c2b9e-4a7d-4c3e-9b2a-1d5e8f7a6c40"
    raw = har(get(f"{B}/payees", 0, J({"payees": [{"id": uid}]}), "Fetch", "application/json"),
              post(f"{B}/pay", {"payee": uid, "date": "2026-12-07"}, 2))  # a date 6 days after the recording
    h, key = redacted(raw)
    for change in ({"payee": "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d", "date": "2026-12-07"},
                   {"payee": uid, "date": "2026-12-08"}):
        t = Tape(h, key=key)
        t.match("GET", f"{B}/payees", resource_type="Fetch")
        t.match("POST", f"{B}/pay", J(change), "application/json", "Fetch")
        d = diff(t)
        assert d["value_differences"], change


# ---- AC 14: canonical comparison -------------------------------------------------------------------------------
@pytest.mark.parametrize("a,b,equal", [
    ("Café", "Café", True), ("abc", "ABC", False), ("a b", "a  b", False),  # strings: NFC, exact
    (25, "25.00", True), ("25.5", 25.50, True), ("007", "7", False), ("25", "26", False),  # numbers
    (True, "true", True), (False, "false", True), (True, "1", False),  # booleans
    (None, "", False), ("", "", True), (None, None, True),  # null / empty
])
def test_ac14_canonical(a, b, equal):
    assert (canonical(a) == canonical(b)) is equal


def _body_case(rec, agent):
    raw = har(post(f"{B}/x", rec, 1))
    h, key = redacted(raw)
    t = Tape(h, key=key)
    t.match("POST", f"{B}/x", J(agent), "application/json", "Fetch")
    return diff(t)


@pytest.mark.parametrize("rec,agent,kind", [
    ({"a": [1, 2]}, {"a": [1, 2]}, None), ({"a": [1, 2]}, {"a": [2, 1]}, "values"),
    ({"a": [1, 2]}, {"a": [1, 2, 3]}, "values"),
    ({"o": {"x": 1}}, {"o": {"x": 1}}, None), ({"o": {"x": 1}}, {"o": {"x": 2}}, "values"),
    ({"a": None}, {"a": ""}, "values"), ({"a": "", "b": 1}, {"b": 1}, "fields"),
])
def test_ac14_arrays_objects_null_missing(rec, agent, kind):
    d = _body_case(rec, agent)
    kinds = d["agent_steps"][0]["kinds"]
    assert (kinds[0] if kinds else None) == kind


def test_ac15_placeholder_sent_back_is_not_a_difference():
    csrf = "Zq9xLk2PwR7mN4vB8cT1yH6s"
    raw = har(get(f"{B}/login", 0, f'<input name="csrf_token" value="{csrf}">'),
              post(f"{B}/login", f"csrf_token={csrf}&q=1", 2, "ok", "application/x-www-form-urlencoded"))
    h, key = redacted(raw)
    page = h["log"]["entries"][0]["response"]["content"]["text"]
    ph = page.split('value="')[1].split('"')[0]
    assert ph.startswith("tfredacted-")
    t = Tape(h, key=key)
    t.match("GET", f"{B}/login", resource_type="Document")
    t.match("POST", f"{B}/login", f"csrf_token={ph}&q=1", "application/x-www-form-urlencoded", "Fetch")
    assert diff(t, fail_on=("any",))["verdict"] == "matched"
    t2 = Tape(h, key=key)
    t2.match("GET", f"{B}/login", resource_type="Document")
    t2.match("POST", f"{B}/login", "csrf_token=tfredacted-cookie-99&q=1", "application/x-www-form-urlencoded", "Fetch")
    assert diff(t2)["value_differences"]


# ---- AC 16: first divergence --------------------------------------------------------------------------------------
FLOW = [get(f"{B}/", 0), get(f"{B}/a", 2), get(f"{B}/b", 4), get(f"{B}/c", 6)]


@pytest.mark.parametrize("agent,kind,step,before", [
    (["/", "/a", "/b", "/c"], None, None, 4),        # identical
    (["/", "/a", "/x", "/b", "/c"], "off-script", 3, 2),  # wandered
    (["/", "/b", "/c"], "missed", 2, 1),             # skipped /a for good
    (["/", "/b", "/a", "/c"], "order", 2, 1),        # made /a, but after /b
    (["/", "/a"], "ended-early", None, 2),          # stopped early
    (["/x", "/", "/a", "/b", "/c"], "off-script", 1, 0),  # wrong first step
])
def test_ac16_first_divergence(agent, kind, step, before):
    d = replay(har(*FLOW), [("GET", u) for u in agent])
    fd = d["first_divergence"]
    if kind is None:
        assert fd is None and d["verdict"] == "matched"
        return
    assert (fd["kind"], fd["agent_step"], fd["steps_matched_before"]) == (kind, step, before)
    assert len(d["agent_steps"]) == len(agent) and [s["n"] for s in d["agent_steps"]] == list(range(1, len(agent) + 1))


def test_ac16_overlapping_steps_are_unordered():
    h = har(get(f"{B}/", 0), get(f"{B}/api/1", 1.0, "{}", "XHR", "application/json"),
            at(get(f"{B}/api/2", 1.01, "{}", "XHR", "application/json"), 1.01, 300),
            get(f"{B}/api/3", 1.02, "{}", "XHR", "application/json"))
    h["log"]["entries"][1]["time"] = 300
    d = replay(h, [("GET", "/"), ("GET", "/api/3"), ("GET", "/api/1"), ("GET", "/api/2")])
    assert d["verdict"] == "matched", d["first_divergence"]


# ---- AC 18: report fields; AC 20: errors --------------------------------------------------------------------------
REPORT_FIELDS = {"schema_version", "verdict", "fail_on", "failed_on", "exit_code", "first_divergence", "agent_steps",
                 "off_script", "value_differences", "values_checked", "values_skipped", "query_differences", "steps",
                 "folded", "background", "websockets", "replay_errors", "latency", "missed", "field_differences",
                 "out_of_order", "agent_requests", "agent_requests_not_in_replay", "calls"}


def test_ac18_report_fields(tmp_path):
    tape = _write_tape(tmp_path, transfer_har())
    report = tmp_path / "r.json"
    _run(tape, "--report", str(report))
    d = json.loads(report.read_text())
    assert REPORT_FIELDS <= set(d) and "passed" not in d and d["schema_version"] == 1
    assert {"recorded_count", "agent_count"} <= set(d["steps"][0])


def test_ac20_input_errors_exit_2_with_one_line(tmp_path, capsys):
    tape = _write_tape(tmp_path, transfer_har())
    bad = tmp_path / "bad.har"
    bad.write_text(json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": f"{B}/"}}]}}))
    for argv in (["run", str(tape), "--ignore", "(", "--", "true"], ["run", str(bad), "--mode", "http", "--", "true"],
                 ["run", str(tmp_path / "missing"), "--", "true"], ["browser", str(bad)], ["scan", str(bad)]):
        assert main(argv) == 2, argv
        e = capsys.readouterr().err
        assert "Traceback" not in e and len(e.strip().splitlines()) == 1, (argv, e)


def test_ac20_internal_error_exits_3_and_debug_shows_traceback(monkeypatch, capsys):
    import trumanflow.cli as cli

    def boom(a):
        raise ZeroDivisionError("bug")
    monkeypatch.setitem(cli.COMMANDS, "check", boom)
    assert main(["check", "x"]) == 3
    assert "Traceback" not in capsys.readouterr().err
    assert main(["--debug", "check", "x"]) == 3
    assert "Traceback" in capsys.readouterr().err
