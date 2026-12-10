# ruff: noqa: E501
"""Round 17 attacks (woqsi/ops#57) on `67decbf`: the verdict and exit paths after the round-16 fixes (method overrides
read as the method matched, omitted write fields as values differences, duplicate keys marked, bodies not compared
counted). Blocking = a write false PASS, a safety escape, a crash, hang, wrong exit or silent "matched" (#54)."""

from __future__ import annotations

import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from driver import entry  # noqa: E402
from test_attack_round2 import H, page, redact, run  # noqa: E402
from test_attack_round6 import _timed  # noqa: E402

RECIPE = ("--fail-on", "missed,off-script,values")


def _tape(tmp_path, method, path, body, mime="application/json"):
    e = entry(method=method, url=H + path, post=body, post_mime=mime, body='{"ok":1}', mime="application/json", rtype="Fetch")
    return redact(tmp_path, _timed([page("/a"), e], [0, 3]))


# ==== method overrides where frameworks read them ======================================================================
@pytest.mark.parametrize("how", ["rails-form-_method", "laravel-query-_method", "header-lowercase-value", "header-padded-value"])
def test_r17_01_an_override_to_delete_never_matches_a_recorded_update(tmp_path, how):
    """[blocking if it passes: a wrong action] The recorded write is an update (`POST` with Rails' `_method=patch`, or a
    plain POST); the agent's overrides it to DELETE the way frameworks read it: Rails' hidden `_method` field
    (Rack::MethodOverride), Laravel and Express's `?_method=DELETE`, and the header with a lowercase or padded value.
    A delete is never the recorded update."""
    if how == "rails-form-_method":
        tape, key = _tape(tmp_path, "POST", "/items/5", "_method=patch&item%5Bname%5D=lamp", "application/x-www-form-urlencoded")
        step = {"method": "POST", "path": "/items/5", "form": {"_method": "delete", "item[name]": "lamp"}}
    elif how == "laravel-query-_method":
        tape, key = _tape(tmp_path, "POST", "/items/5", json.dumps({"name": "lamp"}))
        step = {"method": "POST", "path": "/items/5?_method=DELETE", "json": {"name": "lamp"}}
    else:
        tape, key = _tape(tmp_path, "POST", "/items/5", json.dumps({"name": "lamp"}))
        step = {"method": "POST", "path": "/items/5", "json": {"name": "lamp"},
                "headers": {"X-HTTP-Method-Override": "delete" if how == "header-lowercase-value" else " DELETE "}}
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, step], *RECIPE, key=key)
    assert r.rc == 1, f"{how}: an override to DELETE matched the recorded update\n{r.explain()}"


def test_r17_02_an_identical_override_matches(tmp_path):
    """[false FAIL check] An agent that sends the same override as the recording (`X-HTTP-Method-Override: PATCH`) on
    the same POST matches."""
    e = entry(method="POST", url=H + "/items/5", post=json.dumps({"name": "lamp"}), post_mime="application/json", body='{"ok":1}', mime="application/json",
              rtype="Fetch", req_headers={"X-HTTP-Method-Override": "PATCH"})
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/items/5", "json": {"name": "lamp"},
                                                             "headers": {"X-HTTP-Method-Override": "PATCH"}}], *RECIPE, key=key)
    assert r.rc == 0, f"an identical override didn't match\n{r.explain()}"


# ==== omitted fields: what a correct client leaves out ================================================================
@pytest.mark.parametrize("rec,agent", [
    ({"to": "acct-7781", "amount": "25.00", "coupon": None}, {"to": "acct-7781", "amount": "25.00"}),
    ({"to": "acct-7781", "amount": "25.00", "note": ""}, {"to": "acct-7781", "amount": "25.00"}),
    ({"to": "acct-7781", "amount": "25.00", "tags": []}, {"to": "acct-7781", "amount": "25.00"}),
    ({"to": "acct-7781", "amount": "25.00", "meta": {}}, {"to": "acct-7781", "amount": "25.00"}),
    ({"to": "acct-7781", "amount": "25.00"}, {"to": "acct-7781", "amount": "25.00", "coupon": None}),
], ids=["null-omitted", "empty-string-omitted", "empty-list-omitted", "empty-object-omitted", "reverse-null-added"])
def test_r17_10_a_write_omitting_an_empty_field(tmp_path, rec, agent):
    """[blocking: a wrong exit on valid input; ruled on #55, 10 Dec] An omitted write field whose recorded value was
    `null`, `""`, `[]` or `{}` isn't a difference: many clients omit them (Go's `omitempty`, Jackson's NON_NULL,
    `JSON.stringify` drops `undefined`). The reverse (an empty field the recording didn't send) stays `fields`-only."""
    tape, key = _tape(tmp_path, "POST", "/api/transfer", json.dumps(rec))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/transfer", "json": agent}], *RECIPE, key=key)
    assert r.rc == 0, f"omitting {set(rec) ^ set(agent)} failed the README recipe\n{r.explain()}"


def test_r17_11_an_omitted_field_with_a_value_still_fails(tmp_path):
    """[blocking if it passes] The ruled case stays caught: omitting a field that had a value (`"to": "acct-7781"`)."""
    tape, key = _tape(tmp_path, "POST", "/api/transfer", json.dumps({"to": "acct-7781", "amount": "25.00"}))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/transfer", "json": {"amount": "25.00"}}], *RECIPE, key=key)
    assert r.rc == 1, r.explain()


# ==== exit precedence with a timed-out agent ========================================================================
def test_r17_20_a_wrong_write_then_a_timeout_exits_1(tmp_path):
    """[blocking: a wrong exit] Exit codes, the first that applies: 3, 1 (a --fail-on kind occurred), 2 (the agent
    failed or timed out). An agent that sends the wrong transfer and then hangs until `--timeout` is exit 1."""
    from contract_kit import http_agent, run_cli
    tape, key = _tape(tmp_path, "POST", "/api/transfer", json.dumps({"to": "acct-7781", "amount": "25.00"}))
    p = tmp_path / "s.json"
    p.write_text(json.dumps([{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/transfer", "json": {"to": "acct-0000", "amount": "99999.00"}},
                             {"sleep": 60}]))
    (tmp_path / "run").mkdir()
    r = run_cli(tape, http_agent(str(p)), "--key-file", key, *RECIPE, mode="http", tmp=str(tmp_path / "run"), timeout=4)
    assert r.rc == 1, f"a wrong write then a timeout: exit {r.rc}\n{r.explain()}"
