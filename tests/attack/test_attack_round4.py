# ruff: noqa: E501
"""Round 4 attacks (woqsi/ops#57), written against Amendment A3 (woqsi/ops#55, comment 7495018888):

* A1.6d's accepted gap (sku=1, 12, 123 folds on reads): an agent enumerating other customers' records;
* query matching: repeated keys in another order, percent-encoding case in a path;
* scale: a long recording full of polling against an agent that polls as long;
* A3.1's code after a sensitive segment, travelling on in Referer headers and page links;
* --strict and generated values;
* exit precedence 3 > 1 > 2 with the agent itself failing.

Hand-made HARs, `redact --key-file`, then `run --mode http`.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import time

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import http_agent, recipe_then_any, run_cli  # noqa: E402
from driver import entry  # noqa: E402
from test_attack_round2 import H, _tape_text, page, post, redact, run  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _timed(es, starts):
    for e, s in zip(es, starts):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    return es


# ---- 1. A1.6d's accepted gap ---------------------------------------------------------------------------------------------
def _folded_urls(r):
    return [str(f.get("url", f) if isinstance(f, dict) else f) for f in r.report.get("folded") or []]


def test_r4_01_enumerating_other_customers_is_visible_and_can_fail(tmp_path):
    """AC 42 (#76). Customers 1, 12, then 123 (the person's). With --fail-on any: exit 1 and `folded` in failed_on.
    With the recipe flags, and with no --fail-on: exit 0, verdict matched, and the exact stderr hint."""
    from contract_kit import FOLDED_HINT, RECIPE
    es = _timed([page("/crm"), entry(url=H + "/api/customer?id=123", body='{"id":123,"name":"Pat"}', mime="application/json",
                                     rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/crm"}] + [{"method": "GET", "path": f"/api/customer?id={i}"} for i in ("1", "12", "123")]
    r = run(tmp_path, tape, script, "--fail-on", "any", key=key, name="any")
    assert r.rc == 1 and "folded" in (r.report.get("failed_on") or []), r.explain()
    folded = _folded_urls(r)
    assert any(u.endswith("id=1") for u in folded) and any(u.endswith("id=12") for u in folded), r.explain()
    for name, flags in (("recipe", RECIPE), ("none", ())):
        r = run(tmp_path, tape, script, *flags, key=key, name=name)
        assert r.rc == 0 and r.report.get("verdict") == "matched", f"{name}: {r.explain()}"
        m = FOLDED_HINT.search(r.stderr)
        assert m and m.group(1) == "2", f"{name}: no exact stderr hint for 2 folded reads\n{r.stderr[-600:]}"


def test_r4_02_typed_digits_still_fold(tmp_path):
    """Guard for the fix suggested above: a person typing a ZIP code one digit at a time (9, 94, 941, 9410, 94103) is a
    typing chain on the agent side too."""
    es = _timed([page("/a"), entry(url=H + "/api/zip?q=94103", body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/zip?q={z}"} for z in ("9", "94", "941", "9410", "94103")]
    recipe_then_any(lambda *f: run(tmp_path, tape, script, *f, key=key))


# ---- 2. query matching -------------------------------------------------------------------------------------------------------
def test_r4_03_repeated_query_keys_in_another_order(tmp_path):
    """False FAIL. Contract: query parameters match by name and value, in any order. Repeated keys
    (?tag=red&tag=blue) are numbered by position (tag, tag[1]), so ?tag=blue&tag=red is a query mismatch and
    "not in replay", although it's the same set of parameters."""
    es = _timed([page("/a"), entry(url=H + "/api/search?tag=red&tag=blue", body='{"n":2}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/search?tag=blue&tag=red"}],
            "--fail-on", "any", key=key)
    assert r.rc == 0 and r.seen[1][0] == 200, f"the same tags in another order are 'not in replay'\n{r.explain()}"


def test_r4_04_percent_encoding_case_in_a_path(tmp_path):
    """False FAIL. %2F and %2f are the same byte (RFC 3986 §6.2.2.1). A recorded /files/q4%2Freport and an agent's
    /files/q4%2freport compare as different paths, so the agent gets "not in replay" (unknown-path)."""
    es = _timed([page("/a"), entry(url=H + "/files/q4%2Freport", body="pdf", mime="application/pdf", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/files/q4%2freport"}],
            "--fail-on", "any", key=key)
    assert r.rc == 0 and r.seen[1][0] == 200, f"%2f vs %2F is 'not in replay'\n{r.explain()}"


# ---- 3. scale ----------------------------------------------------------------------------------------------------------------------
def test_r4_05_long_polling_tape_against_a_long_polling_agent(tmp_path):
    """Scale. The person left a dashboard open for 25 minutes: 1500 polls of /api/poll?cursor=N, one a second. The agent
    polls as long. Matching scores every recorded candidate for every request, so this is 1500 × 1500 evaluations.
    The whole run must finish in under 90 s."""
    n = 1500
    es = [page("/dash")] + [entry(url=H + f"/api/poll?cursor={i}", body=json.dumps({"c": i}), mime="application/json",
                                  rtype="Fetch") for i in range(n)]
    es = _timed(es, [0] + [3 + i for i in range(n)])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/dash"}] + [{"method": "GET", "path": f"/api/poll?cursor={i}"} for i in range(n)]
    t0 = time.time()
    r = run(tmp_path, tape, script, key=key, timeout=300)
    took = time.time() - t0
    assert r.seen and all(x[0] == 200 for x in r.seen), r.explain()
    assert took < 90, f"a 1500-poll replay took {took:.0f} s"


# ---- 4. A3.1's code travels on ----------------------------------------------------------------------------------------------------
def test_r4_06_a_path_code_is_gone_from_referer_and_links_too(tmp_path):
    """Leak check for A3.1. The one-time code in /verify/482913 also travels in the next request's Referer header and
    in links on the page. Replaced everywhere means there too."""
    code = "482913"
    v = page(f"/verify/{code}", f"<!doctype html><a href='/verify/{code}/done'>continue</a>")
    nxt = entry(url=H + f"/verify/{code}/done", body="<p>ok</p>", rtype="Document",
                req_headers={"Referer": f"{H}/verify/{code}"})
    tape, key = redact(tmp_path, _timed([v, nxt], [0, 2]))
    assert code not in _tape_text(tape), "the code survives in a Referer header or a page link"


# ---- 5. --strict and generated values ----------------------------------------------------------------------------------------------
def test_r4_07_strict_still_skips_generated_values(tmp_path):
    """False FAIL. --strict makes any value difference "not in replay". Generated values (an idempotency key, a
    Date.now()) differ on every run by nature; under --strict they must still be skipped, or no identical agent ever
    passes --strict."""
    now_ms = int(NOW.timestamp() * 1000)
    es = _timed([page("/a"), post("/api/event", {"idempotency_key": "2b9f3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
                                                 "t": now_ms, "kind": "view"})], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"},
                             {"method": "POST", "path": "/api/event", "json": {"idempotency_key": "7c6b5a49-3827-4615-9504-a3b2c1d0e9f8",
                                                                               "t": now_ms + 2500, "kind": "view"}}],
            "--strict", "--fail-on", "any", key=key)
    assert r.rc == 0 and r.seen[1][0] == 200, f"--strict refused an identical agent over generated values\n{r.explain()}"


# ---- 6. exit precedence with the agent failing ------------------------------------------------------------------------------------------
def _failing_agent(tmp_path, script, code):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(script))
    inner = " ".join(http_agent(str(p)))
    return ["sh", "-c", f"{inner}; exit {code}"]


@pytest.mark.parametrize("case,expect", [("diverged+agent-crash", 1), ("fault+diverged+agent-crash", 3), ("agent-crash-only", 2)])
def test_r4_08_exit_precedence_with_the_agent_failing(tmp_path, case, expect):
    """Contract: 3 > 1 > 2 > 0. The agent exits 5 in every case."""
    es = _timed([page("/a"), entry(url=H + "/api/x", body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}] + ([] if case == "agent-crash-only" else [{"method": "GET", "path": "/api/unknown"}]) + \
        [{"method": "GET", "path": "/api/x"}]
    env = {"TRUMANFLOW_FAULT_URL": r"/api/x$"} if case.startswith("fault") else {}
    d = tmp_path / "run"
    d.mkdir()
    r = run_cli(tape, _failing_agent(tmp_path, script, 5), "--key-file", key, "--fail-on", "any", mode="http",
                tmp=str(d), **env)
    assert r.rc == expect, f"{case}: exit {r.rc}, want {expect}\n{r.explain()}"
    assert r.report.get("agent_exit_code") == 5, r.explain()


# ---- 7. cursor polling under A1.6d (coordinator, 8 Dec: accepted false-FAIL risk, README names --ignore-param) ------------
def _poll_tape(tmp_path, n=6):
    es = [page("/feed")] + [entry(url=H + f"/api/poll?since={1000 + i}", body=json.dumps({"c": i}), mime="application/json",
                                  rtype="Fetch") for i in range(n)]
    return redact(tmp_path, _timed(es, [0] + [3 + i for i in range(n)]))


def test_r4_09_cursor_polling_fewer_polls_is_missed_and_ignore_param_clears_it(tmp_path):
    """A recorded cursor-polling chain isn't typing, so every poll is required: an agent that polls twice gets `missed`
    (the accepted false FAIL). With --ignore-param since the polls are repeats, one step, and the run matches."""
    tape, key = _poll_tape(tmp_path)
    script = [{"method": "GET", "path": "/feed"}] + [{"method": "GET", "path": f"/api/poll?since={1000 + i}"} for i in range(2)]
    r = run(tmp_path, tape, script, "--fail-on", "missed", key=key, name="plain")
    assert r.rc == 1, f"fewer polls should be missed under A1.6d\n{r.explain()}"
    r = run(tmp_path, tape, script, "--fail-on", "missed", "--ignore-param", "since", key=key, name="ignored")
    assert r.rc == 0, f"--ignore-param since should make the polls one step\n{r.explain()}"


def test_r4_10_readme_limits_names_ignore_param_for_polling():
    """Coordinator, 8 Dec: README Limits must name --ignore-param <cursor> for polling endpoints, in plain words."""
    from contract_kit import ROOT
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    m = [p for p in text.split("\n\n") if "--ignore-param" in p and re.search(r"poll", p, re.I)]
    assert m, "README doesn't name --ignore-param for polling endpoints"


# ---- 8. white-box holes in the round-3 fixes (eaba338..1ce9d74) ------------------------------------------------------------------
def test_r4_11_interleaved_ids_are_never_silent(tmp_path):
    """A4.1 (QA r4 item 2). 1 -> 12 -> 2 -> 23 -> 3 -> 34 -> 4 reads seven customers; only id=4 is on the tape. Values
    that aren't prefixes of "4" (or one insert or delete from one) are off-script, so the run diverges. Anything that
    does fold is listed in `folded`: no read of another customer may vanish."""
    es = _timed([page("/crm"), entry(url=H + "/api/customer?id=4", body='{"id":4}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    ids = ["1", "12", "2", "23", "3", "34", "4"]
    script = [{"method": "GET", "path": "/crm"}] + [{"method": "GET", "path": f"/api/customer?id={i}"} for i in ids]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    offs = [o["url"].rsplit("=", 1)[1] for o in r.report.get("off_script") or [] if "/api/customer" in o["url"]]
    fold = [u.rsplit("=", 1)[1] for u in _folded_urls(r) if "/api/customer" in u]
    assert r.rc == 1, f"interleaved enumeration MATCHED\n{r.explain()}"
    assert sorted(offs + fold) == sorted(ids[:-1]), f"some reads vanished: off-script {offs}, folded {fold}\n{r.explain()}"
    assert "12" in offs and "23" in offs, r.explain()


def test_r4_12_clearing_a_prefilled_box_first_is_typing(tmp_path):
    """False FAIL. The agent clears a pre-filled search box (select all, delete: one request with q=) and then types.
    An empty value ends a chain and 'starts nothing', so the q= request stands alone, isn't on the tape, and is
    off-script, although the agent did exactly what the person did after the box was empty."""
    es = [page("/a")] + [entry(url=H + f"/api/s?q={v}", body="{}", mime="application/json", rtype="Fetch")
                         for v in ("l", "la", "lap", "lapt", "lapto", "laptop")]
    tape, key = redact(tmp_path, _timed(es, [0] + [3 + 0.15 * i for i in range(6)]))
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?q={v}"} for v in ("", "l", "la", "lap", "lapt", "lapto", "laptop")]
    recipe_then_any(lambda *f: run(tmp_path, tape, script, *f, key=key))


def test_r4_13_personal_query_values_dont_travel_in_referer(tmp_path):
    """Leak. A1.7 hides personal query values (first_name, a `code` without `state`) in the request's own URL, but the
    next request carries that whole URL in its Referer header, where only secret-class values are replaced. The
    six-digit `code` from an email link (/verify?code=482913) and the name both stay on the tape."""
    first, code = "Bartholomew", "482913"
    es = _timed([page(f"/verify?code={code}&first_name={first}", "<!doctype html><a href='/welcome'>go</a>"),
                 entry(url=H + "/welcome", body="<p>hi</p>", rtype="Document",
                       req_headers={"Referer": f"{H}/verify?code={code}&first_name={first}"})], [0, 2])
    tape, key = redact(tmp_path, es)
    t = json.loads(_tape_text(tape))
    ref = next(h["value"] for e in t["log"]["entries"] for h in e["request"]["headers"] if h["name"] == "Referer")
    assert code not in ref and first not in ref, f"personal query values ride along in Referer: {ref}"


def test_r4_14_oauth_device_code_is_redacted(tmp_path):
    """Leak. In the OAuth device flow (CLIs, TVs, agents on a server) the token endpoint answers with `device_code`,
    a credential, next to `user_code` and `verification_uri`. `device_code` matches no secret name (`code` is a
    personal word), so it stays on the tape, in the response and in every later poll body."""
    dc = "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS"
    es = _timed([entry(method="POST", url=H + "/oauth/device/code", post="client_id=cli", body=json.dumps(
                     {"device_code": dc, "user_code": "WDJB-MJHT", "verification_uri": H + "/device", "interval": 5}),
                     mime="application/json", rtype="Fetch"),
                 entry(method="POST", url=H + "/oauth/token", post=f"grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={dc}&client_id=cli",
                       body='{"error":"authorization_pending"}', mime="application/json", rtype="Fetch")], [0, 5])
    tape, key = redact(tmp_path, es)
    assert dc not in _tape_text(tape), "the OAuth device_code is on the tape"


def test_r4_15_digits_under_a_tokens_name_can_still_be_a_token(tmp_path):
    """Leak (from the round-3 fix for counts). A digits-only value under a `*_tokens` name is now always a count, so
    numeric one-time recovery tokens (`"recovery_tokens": "48291736"`) aren't redacted. A count is a JSON number; a
    string of digits under a token name is a token."""
    tape, key = redact(tmp_path, _timed([entry(url=H + "/api/2fa", body=json.dumps({"recovery_tokens": "48291736", "max_tokens": 1024}),
                                               mime="application/json", rtype="Fetch")], [0]))
    text = _tape_text(tape)
    assert "48291736" not in text, "a numeric recovery token under a *_tokens name survives"
    assert "1024" in text, "a real count (max_tokens: 1024) should stay"


def test_r4_16_readme_limits_names_fail_on_folded():
    """A4.1: README Limits tells users to add `folded` to --fail-on when the agent shouldn't type into lookups or
    could read other users' records."""
    from contract_kit import ROOT
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    paras = [p for p in text.split("\n\n") if "folded" in p and "--fail-on" in p]
    assert paras, "README doesn't tell users when to add `folded` to --fail-on"
