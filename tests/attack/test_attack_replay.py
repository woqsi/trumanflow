# ruff: noqa: E501
"""Attacks on replay fidelity, matching and the report (QA review findings #1-#6, #14-#16), re-pointed to the
0.1.0 contract (woqsi/ops#55): the verdict is `matched`/`diverged`, exit 1 only with `--fail-on`, values are
compared by keyed hash, typed words stay readable, the query must match.
"""

from __future__ import annotations

import os

import pytest
from atk import run_agent

pytestmark = pytest.mark.chrome

SAME_AS_HUMAN = ["items", "cart", "counter", "cors", "range", "gzip", "big", "png"]
ANY = ("--fail-on", "any")


def _matched(r):
    assert r["rc"] == 0 and r["report"].get("verdict") == "matched", r["out"][-1500:]


# ---- guards: what held in the review ---------------------------------------------------------------------------
def test_exact_agent_matches_without_touching_the_site(shop):
    r = shop.run("exact", opts=ANY)
    _matched(r)
    assert r["hits"] == [], f"the real site was hit during replay: {r['hits'][:5]}"


@pytest.mark.parametrize("key", SAME_AS_HUMAN)
def test_agent_sees_what_the_human_saw(shop, key):
    assert shop.run("exact", opts=ANY)["seen"].get(key) == shop.human.get(key)


def test_redirect_with_set_cookie_lands(shop):
    assert shop.run("exact", opts=ANY)["seen"]["redirect"][0] == "/landing"


def test_agent_that_does_nothing_fails_with_fail_on_missed(shop):
    r = shop.run("nothing", "--nothing", opts=("--fail-on", "missed"))
    assert r["rc"] == 1 and r["report"].get("verdict") == "diverged", r["out"][-800:]


def test_agent_that_does_nothing_exits_0_without_fail_on(shop):
    r = shop.run("nothing", "--nothing")
    assert r["rc"] == 0 and r["report"].get("verdict") == "diverged", r["out"][-800:]


# ---- the pass rule (QA #1, #4) -----------------------------------------------------------------------------------
def test_wrong_amount_and_recipient_fails_on_values(shop):
    """Human sent 25.00 to acct-7781; the agent sends 99999.00 to acct-0000."""
    r = shop.run("wrong", "--wrong", opts=("--fail-on", "values"))
    assert r["rc"] == 1 and (r["report"].get("first_divergence") or {}).get("kind") == "values", r["out"][-1500:]


def test_wrong_amount_is_refused_with_strict(shop):
    r = shop.run("wrong_strict", "--wrong", strict=True)
    offs = [o for o in r["report"].get("off_script") or [] if "/api/transfer" in str(o.get("url"))]
    assert offs and offs[0].get("reason") == "values", r["out"][-1500:]


def test_reordered_cart_gets_its_own_answers(shop):
    """The agent adds B then A; it should not be told it added A first."""
    r = shop.run("reorder", "--reorder", opts=("--fail-on", "values,missed,off-script"))
    assert r["seen"]["cart"] == [{"cart": "B"}, {"cart": "A"}], r["seen"]["cart"]
    assert r["rc"] == 0, "the right items in another order is not a values/missed/off-script divergence"


def test_reorder_is_reported_as_order(shop):
    r = shop.run("reorder", "--reorder", opts=("--fail-on", "order"))
    assert r["rc"] == 1 and "order" in (r["report"].get("failed_on") or []), r["out"][-1200:]


@pytest.mark.xfail(strict=False, reason="out of 0.1.0: a wrong Range is listed in README Limits, not fixed")
def test_other_byte_range_is_not_served_wrong_bytes(shop):
    r = shop.run("range2", "--range2")
    st, crange, _ = r["seen"]["range"]
    assert not (st == 206 and crange == "bytes 0-99/4096"), "asked for 100-199, silently got 0-99"


@pytest.mark.slow
def test_repeats_beyond_the_recording_get_the_last_answer(shop):
    """Documented behaviour; guard. Repeats are one step, so the extra calls are no divergence either."""
    r = shop.run("repeat", "--repeat", opts=ANY)
    assert r["seen"]["counter"][-1] == shop.human["counter"][-1]
    _matched(r)


@pytest.mark.slow
def test_favicon_is_not_off_script_and_own_beacon_is_background(shop):
    d = shop.run("extra", "--extra")["report"]
    offs = [str(m.get("url")) for m in d.get("off_script") or []]
    assert not any("favicon" in u for u in offs)
    own = [u for u in offs if u.split("?")[0].endswith("/collect") and "analytics.example.invalid" not in u]
    assert not own, f"a sendBeacon is background (204, background.not_on_tape), not off-script: {own}"
    bg = d.get("background") or {}
    assert any("/collect" in str(x.get("url")) for x in bg.get("not_on_tape") or []), bg


# ---- typed words stay readable (QA #14, contract §3.1) --------------------------------------------------------------
def test_typed_search_word_is_not_erased_from_pages(shop):
    assert shop.run("exact", opts=ANY)["seen"]["search_h1"] == shop.human["search_h1"]


def test_real_product_url_is_served(shop):
    seen = shop.run("exact", opts=ANY)["seen"]["product"]
    assert seen[0] == "/product/laptop-pro-14" and "laptop" in seen[1], seen


# ---- false FAILs on a plain page (polling, autocomplete, unload beacon, WebSocket) --------------------------------
@pytest.fixture(scope="module")
def clean_runs(clean_tape, edge, tmp_path_factory):
    base = tmp_path_factory.mktemp("clean_runs")
    out = {}
    for name, flags in {"same": [], "fast": ["--fast"]}.items():
        ws0 = len(edge.ws_conns)
        log = str(base / f"log_{name}.json")
        r, d = run_agent(clean_tape["dir"], "edge_agents.py", "clean", "--out", log, *flags,
                         report=str(base / f"report_{name}.json"), extra=ANY, EDGE_BASE=edge.url)
        out[name] = {"rc": r.returncode, "report": d or {}, "ws": len(edge.ws_conns) - ws0, "out": r.stdout + r.stderr,
                     "log": open(log).read() if os.path.exists(log) else None}
    return out


def test_agent_identical_to_the_human_matches(clean_runs):
    r = clean_runs["same"]
    assert r["rc"] == 0 and r["report"].get("verdict") == "matched", r["out"][-1500:]


def test_correct_but_faster_agent_that_fills_matches(clean_runs):
    r = clean_runs["fast"]
    assert r["rc"] == 0 and r["report"].get("verdict") == "matched", r["out"][-1500:]


def test_websocket_does_not_reach_the_site_during_replay(clean_runs):
    assert clean_runs["same"]["ws"] == 0 and clean_runs["fast"]["ws"] == 0
