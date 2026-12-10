# ruff: noqa: E501
"""Contract tests (trumanflow 0.1.0, woqsi/ops#55): what counts as a step, chains, query matching, generated
values, the canonical comparison, concurrency and latency.

ACs 9-14, 17 and 22, from the contract only. Local demo servers in tests/sites/, scripted agents, no network.
"""

from __future__ import annotations

import json
import os
import sys
import unicodedata

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sites"))

from contract_kit import (  # noqa: E402
    SLOW,
    Tapes,
    count,
    field_names,
    has_field,
    http_agent,
    needs_chrome,
    recipe_then_any,
    run_cli,
    tf,
)
from driver import entry, har  # noqa: E402

ANY = ("--fail-on", "any")


@pytest.fixture(scope="module")
def site():
    from contract_site import ContractSite
    s = ContractSite().start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def tapes(site, tmp_path_factory):
    return Tapes(site, str(tmp_path_factory.mktemp("steps")))


def _matched(r):
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


# ---- AC 9: beacon and keepalive on pagehide --------------------------------------------------------------------------
@needs_chrome
def test_ac9_identical_agent_on_beacon_page_matches(tapes):
    _matched(tapes.run("beacon", "agent", *ANY))


# ---- AC 10: autocomplete and polling, both directions, and a typo ----------------------------------------------------------
@needs_chrome
@pytest.mark.parametrize("human,agent,folds", [
    ("human-type", "agent-fill", False), ("human-fill", "agent-type", True),
    ("human-typo", "agent-fill", False)],  # A1.6b: the chain's last value (laptop) is new, so the typo chain folds
    ids=["a-human-types-agent-fills", "b-human-fills-agent-types", "c-human-typo"])
def test_ac10_autocomplete_and_polling_match(tapes, human, agent, folds):
    r = recipe_then_any(lambda *f: tapes.run("auto", agent, *f, human=human))  # #76 point 5
    if folds:
        assert count(r.report.get("folded")) > 0, r.explain()
    assert r.seen == "laptop pro, laptop air", f"the agent's last suggestion should be for laptop: {r.seen!r}"


@needs_chrome
def test_ac10c_typo_with_background_matches(tapes):
    """--background still covers an autocomplete endpoint (A1.6's way out; kept as a guard under A1.6b)."""
    _matched(tapes.run("auto", "agent-fill", "--fail-on", "any", "--background", "/api/suggest", human="human-typo"))


# ---- AC 43 (#76): one input event per character into a per-keystroke lookup, recording holds only the final value
@needs_chrome
def test_ac43_key_by_key_agent_on_a_pasted_recording(tapes):
    from contract_kit import RECIPE, folded_count
    r = tapes.run("auto", "agent-insert", *RECIPE, human="human-fill")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()
    folded = [str(f.get("url", f) if isinstance(f, dict) else f) for f in r.report.get("folded") or []]
    assert folded_count(r.report) == 5 and all("/api/suggest?q=" in u for u in folded), r.explain()


# ---- AC 11: query must match, browser and HTTP mode -------------------------------------------------------------------------
def _off(r, path):
    return [o for o in r.report.get("off_script") or [] if path in str(o.get("url"))]


@needs_chrome
@pytest.mark.parametrize("variant,path,closest", [("page25", "/list", "/list?page=1"),
                                                  ("term", "/api/search", "/api/search?q=laptop")])
def test_ac11_query_mismatch_is_not_in_replay_browser(tapes, variant, path, closest):
    r = tapes.run("listing", variant)
    offs = _off(r, path)
    assert offs and offs[0].get("reason") == "query", r.explain()
    assert str(offs[0].get("closest", "")).endswith(closest), r.explain()


@needs_chrome
@pytest.mark.parametrize("variant", ["page25", "term"])
def test_ac11_loose_query_serves_and_reports_browser(tapes, variant):
    r = tapes.run("listing", variant, "--loose-query")
    assert r.report.get("query_differences"), r.explain()
    assert not [o for o in r.report.get("off_script") or [] if o.get("reason") == "query"], r.explain()
    if variant == "page25":
        assert (r.seen or {}).get("page", "").startswith("list page"), r.seen


@needs_chrome
@pytest.mark.parametrize("loose", [False, True], ids=["strict-query", "loose-query"])
def test_ac11_query_rule_in_http_mode(tapes, tmp_path, loose):
    t = tapes.get("listing")
    script = tmp_path / "s.json"
    script.write_text(json.dumps([{"method": "GET", "path": "/list?page=25"}, {"method": "GET", "path": "/api/search?q=tablet"}]))
    r = run_cli(t["dir"], http_agent(str(script)), "--key-file", t["key"], *(["--loose-query"] if loose else []),
                mode="http", tmp=str(tmp_path))
    if loose:
        assert [x[0] for x in r.seen] == [200, 200], r.explain()
        assert r.report.get("query_differences"), r.explain()
    else:
        assert [x[0] for x in r.seen] == [404, 404], r.explain()
        for path, closest in (("/list", "/list?page=1"), ("/api/search", "/api/search?q=laptop")):
            offs = _off(r, path)
            assert offs and offs[0].get("reason") == "query" and str(offs[0].get("closest", "")).endswith(closest), \
                r.explain()


# ---- AC 12: client-generated values --------------------------------------------------------------------------------------------
def _skipped(r, reason="generated"):
    return [x for x in r.report.get("values_skipped") or [] if isinstance(x, dict) and x.get("reason") == reason]


@needs_chrome
def test_ac12_generated_values_cause_no_divergence(tapes):
    r = tapes.run("gen", "agent", *ANY)
    _matched(r)
    names = field_names(_skipped(r))
    for f in ("idempotency_key", "t", "r", "rq", "at", "utm_source", "utm_campaign", "gclid"):
        assert has_field(names, f), f"{f} not in values_skipped as generated: {names}"


@needs_chrome
def test_ac12_oauth_identical_agent_matches(tapes):
    r = tapes.run("oauth", "agent", *ANY)
    _matched(r)
    names = field_names(_skipped(r))
    for f in ("state", "code_challenge", "code_verifier"):
        assert has_field(names, f), f"{f} not in values_skipped as generated: {names}"


# ---- AC 13: shaped like generated, but data -------------------------------------------------------------------------------------
@needs_chrome
@pytest.mark.parametrize("variant,field", [("wrong-uuid", "recipient_id"), ("wrong-date", "date")])
def test_ac13_data_that_looks_generated_is_compared(tapes, variant, field):
    r = tapes.run("pay", variant, "--fail-on", "values")
    assert r.rc == 1 and r.fd.get("kind") == "values", r.explain()
    assert has_field(field_names(r.report.get("value_differences")), field), r.explain()
    assert not has_field(field_names(_skipped(r)), field), f"{field} was skipped as generated"


# ---- AC 14: the canonical comparison, one match and one difference per line (HTTP mode) ----------------------------------------
H = "https://canon.example.test"
REC = {"s_nfc": "Zoë Ann", "s_case": "Zoë Ann", "s_ws": "Zoë Ann", "n_str_num": "25.00", "n_num_str": 25,
       "zip": "02134", "b_bool_str": True, "b_str_bool": "true", "nul": None, "emp": "", "arr": [1, 2],
       "arr_len": [1, 2], "obj": {"a": {"b": "x"}}}
MATCH = {"s_nfc": unicodedata.normalize("NFD", "Zoë Ann"), "s_case": "Zoë Ann", "s_ws": "Zoë Ann", "n_str_num": 25,
         "n_num_str": "25.0", "zip": "02134", "b_bool_str": "true", "b_str_bool": True, "nul": None, "emp": "",
         "arr": [1, 2], "arr_len": [1, 2], "obj": {"a": {"b": "x"}}}
DIFF = {"s_nfc": "Zoe Ann", "s_case": "zoë ann", "s_ws": "Zoë Ann ", "n_str_num": "25.01", "n_num_str": 26,
        "zip": 2134, "b_bool_str": "1", "b_str_bool": "TRUE", "nul": "", "emp": None, "arr": [2, 1],
        "arr_len": [1, 2, 3], "obj": {"a": {"b": "y"}}}


@pytest.fixture(scope="module")
def canon(tmp_path_factory):
    d = tmp_path_factory.mktemp("canon")
    es = [entry(url=H + "/form", body="<form><input type=hidden name=csrf_token value='csrfTok8Lm2Qx7Vb4Nz'></form>"),
          entry(method="POST", url=H + "/match", post=json.dumps(REC), post_mime="application/json", body='{"ok":1}',
                mime="application/json", rtype="Fetch"),
          entry(method="POST", url=H + "/diff", post=json.dumps(REC), post_mime="application/json", body='{"ok":2}',
                mime="application/json", rtype="Fetch"),
          entry(method="POST", url=H + "/missing", post=json.dumps({"keep": "k1", "gone": "g1"}),
                post_mime="application/json", body='{"ok":3}', mime="application/json", rtype="Fetch"),
          entry(method="POST", url=H + "/csrf", post=json.dumps({"csrf_token": "csrfTok8Lm2Qx7Vb4Nz", "item": "b7"}),
                post_mime="application/json", body='{"ok":4}', mime="application/json", rtype="Fetch")]
    for i, e in enumerate(es):
        e["startedDateTime"] = f"2026-12-07T10:00:{i:02d}.000Z"
    (d / "raw.har").write_text(json.dumps(har(*es)))
    key = str(d / "k.key")
    r = tf("redact", str(d / "raw.har"), str(d / "tape"), "--key-file", key)
    assert r.returncode == 0, r.stdout + r.stderr
    tape_text = (d / "tape" / "tape.har").read_text()
    import re
    ph = re.findall(r"tfredacted-[a-z]+-\d+", tape_text)
    return str(d / "tape"), key, d, tape_text, ph


def _canon_run(canon, name, script):
    tape, key, d, _, _ = canon
    p = d / f"{name}.json"
    p.write_text(json.dumps(script, ensure_ascii=False))
    os.makedirs(d / name, exist_ok=True)
    return run_cli(tape, http_agent(str(p)), "--key-file", key, mode="http", tmp=str(d / name))


def _vd_fields(r, path):
    return field_names([v for v in r.report.get("value_differences") or [] if path in str(v.get("url"))])


def test_ac14_every_match_line_matches(canon):
    r = _canon_run(canon, "match", [{"method": "POST", "path": "/match", "json": MATCH}])
    assert r.report.get("values_checked") is True and "value_differences" in r.report, r.explain()
    assert not _vd_fields(r, "/match"), r.explain()
    assert not [f for f in r.report.get("field_differences") or [] if "/match" in str(f.get("url"))], r.explain()


@pytest.mark.parametrize("field", list(DIFF))
def test_ac14_every_difference_line_differs(canon, field):
    body = dict(MATCH)
    body[field] = DIFF[field]
    r = _canon_run(canon, f"diff-{field}", [{"method": "POST", "path": "/diff", "json": body}])
    vd = _vd_fields(r, "/diff")
    fdiff = [f for f in r.report.get("field_differences") or [] if "/diff" in str(f.get("url"))]
    if field == "arr_len":  # a different length may surface as values or fields; it must surface
        assert has_field(vd, field) or fdiff, r.explain()
    else:
        assert has_field(vd, field), f"{field}: {REC[field]!r} vs {DIFF[field]!r} not a values difference\n{r.explain()}"
        others = [n for n in vd if not has_field([n], field)]
        assert not others, f"only {field} changed, but these were reported too: {others}"


def test_ac14_missing_is_a_fields_difference(canon):
    r = _canon_run(canon, "missing", [{"method": "POST", "path": "/missing", "json": {"keep": "k1"}}])
    fdiff = [f for f in r.report.get("field_differences") or [] if "/missing" in str(f.get("url"))]
    assert fdiff and has_field(field_names(fdiff), "gone"), r.explain()


def test_ac14_placeholder_matches_only_the_same_placeholder(canon):
    tape, key, d, text, ph = canon
    assert "csrfTok8Lm2Qx7Vb4Nz" not in text, "the CSRF token should be a placeholder on the tape"
    tape_json = json.loads(text)
    rec_body = next(json.loads(e["request"]["postData"]["text"]) for e in tape_json["log"]["entries"]
                    if e["request"]["url"].endswith("/csrf"))
    p = rec_body["csrf_token"]
    assert p.startswith("tfredacted-"), rec_body
    other = "tfredacted-field-9999"
    r = _canon_run(canon, "ph-same", [{"method": "POST", "path": "/csrf", "json": {"csrf_token": p, "item": "b7"}}])
    assert not has_field(_vd_fields(r, "/csrf"), "csrf_token"), r.explain()
    r = _canon_run(canon, "ph-other", [{"method": "POST", "path": "/csrf", "json": {"csrf_token": other, "item": "b7"}}])
    assert has_field(_vd_fields(r, "/csrf"), "csrf_token"), r.explain()


# ---- AC 17: concurrent XHRs on load are unordered -------------------------------------------------------------------------------
@needs_chrome
def test_ac17_concurrent_xhrs_identical_agent_matches_repeatedly(tapes):
    runs = 20 if SLOW else 3
    for i in range(runs):
        r = tapes.run("concurrent", "agent", *ANY)
        assert r.rc == 0 and r.report.get("verdict") == "matched", f"run {i + 1}/{runs}\n{r.explain()}"


# ---- AC 22: latency ---------------------------------------------------------------------------------------------------------------
@needs_chrome
def test_ac22_latency_recorded_makes_every_step(tapes):
    without = tapes.run("latency", "agent")
    assert count(without.report.get("missed")) > 0, f"without --latency the agent should miss steps\n{without.explain()}"
    with_lat = tapes.run("latency", "agent", "--latency", "recorded")
    assert count(with_lat.report.get("missed")) == 0, with_lat.explain()
    assert with_lat.report.get("latency") == "recorded", with_lat.explain()


# ---- AC 45 (#76): --fail-on folded with folded reads and no other divergence -------------------------------------------
def test_ac45_fail_on_folded_alone(tmp_path):
    import datetime as dt
    now = dt.datetime.now(dt.timezone.utc)
    es = [entry(url="https://fold.example.test/a", body="<p>a</p>", rtype="Document"),
          entry(url="https://fold.example.test/api/s?q=laptop", body="{}", mime="application/json", rtype="Fetch")]
    for i, e in enumerate(es):
        e["startedDateTime"] = (now + dt.timedelta(seconds=3 * i)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    (tmp_path / "raw.har").write_text(json.dumps(har(*es)))
    key = str(tmp_path / "k.key")
    assert tf("redact", str(tmp_path / "raw.har"), str(tmp_path / "tape"), "--key-file", key).returncode == 0
    script = tmp_path / "s.json"
    script.write_text(json.dumps([{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?q={v}"}
                                                                      for v in ("l", "la", "lap", "lapt", "lapto", "laptop")]))
    r = run_cli(str(tmp_path / "tape"), http_agent(str(script)), "--key-file", key, "--fail-on", "folded", mode="http",
                tmp=str(tmp_path))
    assert r.rc == 1 and r.report.get("exit_code") == 1, r.explain()
    assert r.report.get("failed_on") == ["folded"], r.explain()
    assert r.report.get("verdict") == "matched" and r.report.get("first_divergence") is None, r.explain()
    assert r.last_line.startswith("FAILED: diverged on folded"), r.last_line
