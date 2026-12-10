# ruff: noqa: E501
"""Attacks on the completeness check (QA review findings #17-#20).

Re-pointed to the 0.1.0 contract (woqsi/ops#55) where it changed things; otherwise README: trumanflow "records every network call in every tab, popup, iframe and worker. It then checks the
recording against Chrome's own network log, so nothing is silently missing." and "Bodies the page threw away
before they could be fetched, such as a redirect or an unload beacon, are recovered from NetLog."
"""

from __future__ import annotations

import os

import pytest
from atk import rec
from driver import set_start_url, tf

from trumanflow.har import load_har

pytestmark = pytest.mark.chrome


def _verdict(tape_dir):
    r = tf("check", tape_dir)
    return r.returncode, (r.stdout.strip().splitlines() or [""])[-1]


def _on_tape(h, path):
    return [e for e in h["log"]["entries"] if path in e["request"]["url"]]


def test_complete_means_unread_bodies_are_on_the_tape_or_counted_lost(leak):
    """A fetch whose body the page never reads is saved as a 200 with an empty body ("unfinished")."""
    rc, verdict = _verdict(leak["red_dir"])
    unread = [e for e in leak["red"]["log"]["entries"] if e["request"]["url"].endswith("/api/unread")]
    assert unread, "setup: expected the fire-and-forget /api/unread fetch on the tape"
    empty = [e["request"]["url"] for e in unread if not e["response"]["content"].get("text")]
    if empty and rc == 0:
        pytest.fail(f"{verdict!r}, but these bodies are empty on the tape: {empty}")


@pytest.fixture(scope="module")
def shared_worker_tape(edge, tmp_path_factory):
    from edge_agents import clean
    out = str(tmp_path_factory.mktemp("cbm") / "tape")
    rec(out, lambda port: clean(port, edge.url, "/clean-shared", dwell=2))
    set_start_url(out, edge.url + "/clean-shared")
    return out


def test_complete_means_the_unload_beacon_is_on_the_tape(shared_worker_tape):
    """With a SharedWorker on the page, the beacon is "explained" by a timing guess and left off the tape."""
    h = load_har(os.path.join(shared_worker_tape, "tape.har"))
    rc, verdict = _verdict(shared_worker_tape)
    if rc == 0:
        assert _on_tape(h, "/beacon-unload"), f"{verdict!r}, but the page's unload beacon is not on the tape"


def test_unload_beacon_is_recovered_onto_the_tape(clean_tape):
    assert _on_tape(clean_tape["har"], "/beacon-unload"), "the unload beacon is not on the tape"


def test_gaps_are_reported_when_the_beacon_is_missing(clean_tape):
    """Honesty guard: if the beacon is missing, check must not say COMPLETE."""
    if not _on_tape(clean_tape["har"], "/beacon-unload"):
        assert _verdict(clean_tape["dir"])[0] == 1


def test_shared_worker_script_is_on_the_tape_or_counted_lost(escape_run):
    """Contract §7: replaying shared-worker scripts is out of 0.1.0; a status-0 one counts as lost instead."""
    es = _on_tape(escape_run["har"], "/shared.js")
    assert es, "the SharedWorker script is not on the tape at all"
    if any(not e["response"]["status"] for e in es):
        lost = [str(x.get("url", x) if isinstance(x, dict) else x)
                for x in (escape_run["meta"].get("completeness") or {}).get("bodies_lost") or []]
        assert any("/shared.js" in u for u in lost), f"status-0 /shared.js is not in bodies_lost: {lost}"


def test_service_worker_script_is_on_the_tape_or_flagged(escape_run):
    if not _on_tape(escape_run["har"], "/sw.js"):
        assert _verdict(escape_run["tape"])[0] == 1, "/sw.js is missing and check still says COMPLETE"


def test_no_false_gaps_on_a_plain_flow(shop):
    comp = shop.meta["completeness"]
    assert comp["unexplained"] == 0 and comp["bodies_lost"] == [], comp
