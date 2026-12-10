# ruff: noqa: E501
"""ACs 46-48 (woqsi/ops#90, Product decision 8 Dec 2026): agent-side folding is strict prefixes.

A not-on-tape agent read folds only when it belongs to a run (today's boundaries: one method and path, the same
other parameters, each read within 2 s of the previous one, 3+ members or 2 within 100 ms) and is a proper prefix of
an on-tape value read in that same run; the empty value folds only as a run's first member. Everything else not on
the tape is `off-script`. Order inside a run is ignored. The recorded side is unchanged.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import random
import sys
from urllib.parse import quote

SITES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import RECIPE, assert_strict, http_agent, qval, run_cli, strict_split, tf  # noqa: E402
from driver import entry, har  # noqa: E402

H = "https://shop.example.test"
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _tape(tmp_path, values, path="/api/suggest", param="q"):
    """The person opened /search, then (3 s later) one lookup per value, 0.15 s apart."""
    es = [entry(url=H + "/search", body="<!doctype html><p>search</p>")]
    es += [entry(url=H + f"{path}?{param}=" + quote(v), body=json.dumps({"q": v}), mime="application/json", rtype="Fetch") for v in values]
    for i, e in enumerate(es):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=0 if i == 0 else 3 + 0.15 * i)).isoformat().replace("+00:00", "Z")
        e["time"] = 30
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(*es)))
    key = str(tmp_path / "tape.key")
    cp = tf("redact", str(raw), str(tmp_path / "tape"), "--key-file", key)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    return str(tmp_path / "tape"), key


def _run(tmp_path, tape, key, values, *flags, path="/api/suggest", param="q", name="run"):
    script = [{"method": "GET", "path": "/search"}] + [{"method": "GET", "path": f"{path}?{param}=" + quote(v)} for v in values]
    p = tmp_path / f"{name}.json"
    p.write_text(json.dumps(script, ensure_ascii=False))
    d = tmp_path / name
    d.mkdir(exist_ok=True)
    return run_cli(tape, http_agent(str(p)), "--key-file", key, *flags, mode="http", tmp=str(d))


# ---- AC 46: typos, branches and IME on the agent side are off-script --------------------------------------------------------
def test_ac46a_a_typo_fixed_with_backspace_is_off_script(tmp_path):
    """AC 46: `l, la, lapx, lap, lapt` toward the on-tape `lapt`: `lapx` is off-script (reason `query`) and not in
    `folded`; `l`, `la`, `lap` fold."""
    vals = ["l", "la", "lapx", "lap", "lapt"]
    tape, key = _tape(tmp_path, ["lapt"])
    r = _run(tmp_path, tape, key, vals, "--fail-on", "off-script")
    assert r.rc == 1, r.explain()
    assert_strict(r, vals, {"lapt"}, qval)


def test_ac46b_a_deletion_branch_is_off_script(tmp_path):
    """AC 46: `4, 41, 4` toward the on-tape `4`: `41` is off-script, reason `query`, not folded."""
    vals = ["4", "41", "4"]
    tape, key = _tape(tmp_path, ["4"], path="/api/account", param="id")
    r = _run(tmp_path, tape, key, vals, "--fail-on", "off-script", path="/api/account", param="id")
    assert r.rc == 1, r.explain()
    assert_strict(r, vals, {"4"}, qval)


def test_ac46c_an_ime_sequence_is_off_script(tmp_path):
    """AC 46: `n, ni, nih, niha, nihao, 你好` toward the on-tape `你好`: every not-on-tape read is off-script."""
    vals = ["n", "ni", "nih", "niha", "nihao", "你好"]
    tape, key = _tape(tmp_path, ["你好"])
    r = _run(tmp_path, tape, key, vals, "--fail-on", "off-script")
    assert r.rc == 1 and not (r.report.get("folded") or []), r.explain()
    assert_strict(r, vals, {"你好"}, qval)


def test_ac46d_background_on_a_suggestion_endpoint_matches(tmp_path):
    """AC 46: with `--background` on the suggestion endpoint, the same typo-and-fix run is `matched` under the
    README recipe (the endpoint is out of every check)."""
    tape, key = _tape(tmp_path, ["lapt"])
    r = _run(tmp_path, tape, key, ["l", "la", "lapx", "lap", "lapt"], *RECIPE, "--background", "/api/suggest")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


# ---- AC 47: out-of-order delivery ----------------------------------------------------------------------------------------------
def test_ac47_keystroke_reads_delivered_out_of_order_still_fold(tmp_path):
    """AC 47: the reads of one run arrive out of order (`la` before `l`, `lapt` before `lap`); every not-on-tape read
    is a prefix of the on-tape `laptop` and folds. 5 orders, fixed seed."""
    tape, key = _tape(tmp_path, ["laptop"])
    rng = random.Random(46)
    for n in range(5):
        vals = ["l", "la", "lap", "lapt", "lapto"]
        rng.shuffle(vals)
        vals.append("laptop")
        r = _run(tmp_path, tape, key, vals, *RECIPE, name=f"order{n}")
        assert r.rc == 0 and len(r.report.get("folded") or []) == 5, f"order {vals}\n{r.explain()}"


# ---- AC 48: an abandoned longer value in the same run -----------------------------------------------------------------------
def test_ac48a_an_abandoned_longer_search_does_not_stop_the_prefixes(tmp_path):
    """AC 48: the agent typed `laptop pro 14`, then (no empty read: Puppeteer clears without an event) `laptop`, the
    person's search. The prefixes of `laptop` fold; the abandoned search's own reads (`laptop `, `laptop p` ...)
    are off-script."""
    long = "laptop pro 14"
    vals = [long[:i] for i in range(1, len(long) + 1)] + ["l", "la", "lap", "lapt", "lapto", "laptop"]
    tape, key = _tape(tmp_path, ["laptop"])
    r = _run(tmp_path, tape, key, vals, "--fail-on", "off-script")
    fold, off = strict_split(vals, {"laptop"})
    assert fold == {"l", "la", "lap", "lapt", "lapto"} and "laptop pro 14" in off
    assert r.rc == 1, r.explain()
    assert_strict(r, vals, {"laptop"}, qval)


def test_ac48b_r3_07_folds_the_prefixes_of_phone(tmp_path):
    """AC 48: `l … laptop … l`, a cleared box, then `p … phone` (on the tape). The empty value after a non-empty one
    ends the first run and starts the second, as its first member: it folds, and so do `p … phon`. The abandoned
    `laptop` reads are off-script."""
    first = ["l", "la", "lap", "lapt", "lapto", "laptop", "lapto", "lapt", "lap", "la", "l"]
    second = ["", "p", "ph", "pho", "phon", "phone"]
    tape, key = _tape(tmp_path, ["phone"])
    r = _run(tmp_path, tape, key, first + second, "--fail-on", "off-script")
    folded = {qval(f["url"]) for f in r.report.get("folded") or []}
    offs = {qval(o["url"]) for o in r.report.get("off_script") or []}
    assert folded == {"", "p", "ph", "pho", "phon"}, f"folded {sorted(folded)}\n{r.explain()}"
    assert {"laptop", "lapto", "l"} <= offs and r.rc == 1, r.explain()
