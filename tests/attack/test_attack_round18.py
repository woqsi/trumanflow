# ruff: noqa: E501
"""Round 18 attacks (woqsi/ops#57) on `680ec2b`, the decider: the pruned comparison for empty values (`c3f9b65`,
`0991a30`, without their own review pass) and the exit and last-line changes (`680ec2b`). Blocking = a write false
PASS, a safety escape, a crash, hang, wrong exit or silent "matched" (#54)."""

from __future__ import annotations

import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import traceback_in  # noqa: E402
from driver import entry  # noqa: E402
from test_attack_round2 import H, page, redact, run  # noqa: E402
from test_attack_round6 import _timed  # noqa: E402

RECIPE = ("--fail-on", "missed,off-script,values")


def _write(tmp_path, rec, agent, raw_agent=None, flags=RECIPE):
    e = entry(method="POST", url=H + "/api/save", post=rec if isinstance(rec, str) else json.dumps(rec), post_mime="application/json",
              body='{"ok":1}', mime="application/json", rtype="Fetch")
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    step = {"method": "POST", "path": "/api/save"}
    step.update({"raw": raw_agent, "headers": {"Content-Type": "application/json"}} if raw_agent is not None else {"json": agent})
    return run(tmp_path, tape, [{"method": "GET", "path": "/a"}, step], *flags, key=key)


@pytest.mark.parametrize("rec,agent", [
    ({"items": [{"sku": "A", "qty": 1}, None, {"sku": "B", "qty": 2}]}, {"items": [{"sku": "A", "qty": 1}, {"sku": "C", "qty": 2}]}),
    ({"to": "acct-7781", "memo": None, "amount": "25.00"}, {"to": "acct-7781", "memo": "acct-0000", "amount": "25.00"}),
    ({"to": "acct-7781", "amount": "25.00", "flags": {}}, {"to": "acct-7781", "amount": "25.00", "flags": {"admin": True}}),
    ({"to": "acct-7781", "amount": "25.00", "roles": []}, {"to": "acct-7781", "amount": "25.00", "roles": ["admin"]}),
    ({"a": "", "b": "acct-7781"}, {"a": "acct-7781"}),
    ({"recipients": ["acct-7781", None]}, {"recipients": [None, "acct-0000"]}),
    ({"payee": {"id": "p-1", "note": ""}, "amount": "25.00"}, {"payee": {"note": "p-1"}, "amount": "25.00"}),
    ({"lines": [[], ["x"]]}, {"lines": [["x"], ["y"]]}),
], ids=["array-gap-then-wrong-item", "value-into-recorded-null", "flag-into-recorded-empty-object", "role-into-recorded-empty-list",
        "value-moved-into-recorded-empty", "recipient-moved-past-a-null", "id-moved-into-sibling", "nested-list-shift"])
def test_r18_01_the_pruned_comparison_never_passes_a_wrong_write(tmp_path, rec, agent):
    """[blocking if it passes: a false PASS on a write] The empty-value pruning lines up writes whose clients drop empty
    values; it must never line up a different write. A wrong item after a recorded gap, a value put into a field or
    container the recording sent empty, a value moved to another key or position, a shifted nested list: each is a
    values difference under the README recipe."""
    r = _write(tmp_path, rec, agent)
    assert r.rc == 1, f"a wrong write matched after pruning\n{r.explain()}"


@pytest.mark.parametrize("rec,agent", [
    ({"items": [{"sku": "A"}, None, {"sku": "B"}]}, {"items": [{"sku": "A"}, {"sku": "B"}]}),
    ({"a": {"b": None, "c": "x"}, "d": []}, {"a": {"c": "x"}}),
], ids=["array-gap-dropped", "nested-empties-dropped"])
def test_r18_02_dropped_empties_still_match(tmp_path, rec, agent):
    """[false FAIL check] A client that drops empty values (a null array member, a nested null, an empty list) matches."""
    r = _write(tmp_path, rec, agent)
    assert r.rc == 0, r.explain()


@pytest.mark.parametrize("how", ["colliding-keys", "deep"])
def test_r18_03_fallback_bodies_dont_crash_or_pass(tmp_path, how):
    """[blocking if it crashes or passes] Bodies the pruned view refuses fall back to the plain comparison: keys that
    collide (`{"a.b": 1, "a": {"b": 2}}`) and a very deep body. A changed value still differs; nothing crashes."""
    if how == "colliding-keys":
        rec, raw = {"a.b": "acct-7781", "a": {"b": "25.00"}}, json.dumps({"a.b": "acct-0000", "a": {"b": "25.00"}})
    else:
        rec = "[" * 3000 + '"acct-7781"' + "]" * 3000
        raw = "[" * 3000 + '"acct-0000"' + "]" * 3000
    r = _write(tmp_path, rec, None, raw_agent=raw)
    assert not traceback_in(r.stdout + r.stderr) and r.rc != 3, f"{how}: crashed (exit {r.rc})\n{r.explain()}"
    assert r.rc != 0 or "not compared" in r.last_line, f"{how}: a changed value matched silently\n{r.explain()}"


def test_r18_10_exit_2_from_a_failed_agent_says_so(tmp_path):
    """[a wrong exit or a misleading last line] An agent that crashes: exit 2, and the last line says the agent failed,
    not "--fail-on is none"."""
    from contract_kit import run_cli
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    (tmp_path / "run").mkdir()
    r = run_cli(tape, [sys.executable, "-c", "import sys; sys.exit(3)"], "--key-file", key, mode="http", tmp=str(tmp_path / "run"))
    assert r.rc == 2 and "agent failed" in r.last_line, f"exit {r.rc}: {r.last_line}"


def test_r18_11_a_usage_exit_2_doesnt_blame_the_agent(tmp_path):
    """[a misleading last line] Exit 2 for a usage reason (`--fail-on values` with no key) never says the agent failed."""
    from contract_kit import http_agent, run_cli
    tape, key = redact(tmp_path, _timed([page("/a"), entry(method="POST", url=H + "/s", post="name=Bartholomew&x=1", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    p = tmp_path / "s.json"
    p.write_text(json.dumps([{"method": "GET", "path": "/a"}]))
    (tmp_path / "run").mkdir()
    r = run_cli(tape, http_agent(str(p)), "--fail-on", "values", mode="http", tmp=str(tmp_path / "run"), TRUMANFLOW_KEY_DIR=str(tmp_path / "nokeys"))
    assert r.rc == 2 and "agent failed" not in (r.stdout + r.stderr), f"exit {r.rc}: {r.stdout[-200:]}{r.stderr[-200:]}"


@pytest.mark.parametrize("rec,raw", [
    ([{"sku": "A", "qty": 1}], '[{"sku": "A", "qty": 1}, {}]'),
    ([{"sku": "A", "qty": 1}], '[{}, {"sku": "A", "qty": 1}]'),
    ({"items": [{"sku": "A", "qty": 1}]}, '{"items": [{"sku": "A", "qty": 1}, {}]}'),
    ({"items": [{"sku": "A", "qty": 1}]}, '{"items": [{"sku": "A", "qty": 1}, {"id": null}]}'),
    ({"items": [{"sku": "A", "qty": 1}]}, '{"items": [{"sku": "A", "qty": 1}, []]}'),
    ({"m": [["a"]]}, '{"m": [["a"], []]}'),
    ({"o": {"lines": [{"sku": "A"}]}}, '{"o": {"lines": [{"sku": "A"}, {"sku": null, "qty": null}]}}'),
    ([["a", "b"]], '[["a", "b"], []]'),
], ids=["top-level-trailing-empty-object", "top-level-leading-empty-object", "nested-empty-object", "nested-id-null-object",
        "nested-empty-list-in-objects", "array-of-arrays-empty", "deep-object-of-nulls", "top-level-array-of-arrays"])
def test_r18_04_an_extra_empty_member_in_an_array_is_a_difference(tmp_path, rec, raw):
    """[blocking if it passes: a false PASS on a write; review found the class on `680ec2b`] An array of objects or arrays
    that gains an extra empty member (`{}`, `[]`, `{"id": null}`, an object of nulls), at the end or the start, top-level,
    nested or deep, is a different write: a cart line, a recipient or a row the server will see. Under the README recipe
    it fails, never a silent pass."""
    r = _write(tmp_path, rec, None, raw_agent=raw)
    assert r.rc == 1, f"an extra empty member passed\n{r.explain()}"


@pytest.mark.parametrize("rec,raw", [
    ({"items": [{"sku": "A", "qty": 1}]}, '{"items": [{"sku": "A", "qty": 1}, {"sku": "A", "qty": 1}]}'),
    ({"items": [{"sku": "A"}, {"sku": "B"}]}, '{"items": [{"sku": "A"}, {}, {"sku": "B"}]}'),
    ({"ids": [1, 2]}, '{"ids": [1, 2, null]}'),
    ({"ids": ["a", "b"]}, '{"ids": ["a", "b", ""]}'),
    ({"tags": []}, '{"tags": [null]}'),
    ({"tags": []}, '{"tags": ["admin"]}'),
    ({"items": [None, {"sku": "A"}]}, '{"items": [{"sku": "A"}, {"sku": "B"}]}'),
    ({"to": ["acct-7781"]}, '{"to": ["acct-7781", "acct-0000"]}'),
], ids=["duplicated-cart-line", "empty-member-in-the-middle", "trailing-null-id", "trailing-empty-string-id", "null-into-recorded-empty-list",
        "value-into-recorded-empty-list", "real-extra-after-recorded-null", "extra-recipient"])
def test_r18_05_more_extra_members(tmp_path, rec, raw):
    """[blocking if it passes: a false PASS on a write] More of the extra-member class: a cart line sent twice, an empty
    member inserted mid-array, an extra `null` or `""` id, a member in a list the recording sent empty, a real extra
    member after a recorded `null`, a second recipient. Each is a different write; under the README recipe it fails.
    (Not the edge ruled 0.1.1 on #111: an extra all-empty inner member under a recorded wholly empty member.)"""
    r = _write(tmp_path, rec, None, raw_agent=raw)
    assert r.rc == 1, f"an extra member passed\n{r.explain()}"
