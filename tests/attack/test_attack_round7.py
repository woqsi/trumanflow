# ruff: noqa: E501
"""Round 7 attacks (woqsi/ops#57), written against Amendments A6 and A6.5 (woqsi/ops#55) before Eng's fixes land:

* run-time chain membership (A6.5c): a stored mark may only make a GET/HEAD read of a real chain optional, agrees
  with the run's options and with the tape as it is (times, other tapes' marks), and never covers a chain's last read;
* A6.1's per-run branch limit, keyed on the box: the same path written another way (dot segments, escaped letters)
  or the parameter name escaped is still the same box;
* A6.3 / A6.4 / A6.5a / A6.5b edges: 12 kana, mixed runs, Latin -> Cyrillic, voiced vs unvoiced kana, half-width
  voiced kana, a compound final splitting across syllables, Hangul enumeration split by the 2 s gap;
* item 7's decoded-value comparison: it must still find `\\u003d`-escaped and double-escaped URLs, and must not
  touch the same letters in other parameters or in page text;
* new angles on the fixes for items 11 and 15: odd parameter names, and a number bomb now that bodies keep exact
  decimals.

None of these has run against the A6/A6.5 build yet.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import time
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import RECIPE, assert_strict, qval, strict_split  # noqa: E402
from contract_kit import needs_chrome as needs_chrome_r7  # noqa: E402
from driver import entry  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import (  # noqa: E402
    _find_chain_annotation,
    _folded,
    _offs,
    _one_read,
    _post,
    _reads,
    _sig,
    _timed,
    _typed_city_tape,
    _val,
)

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _flip(tmp_path, vals, name="run"):
    """#90 (AC 46): one agent run toward the on-tape last value; strict prefixes fold, the rest are off-script."""
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), "--fail-on", "off-script", key=key, name=name)
    assert_strict(r, vals, {vals[-1]}, qval)
    assert r.rc == (1 if strict_split(vals, {vals[-1]})[1] else 0), r.explain()
    return r


def _save(tape, h):
    json.dump(h, open(os.path.join(tape, "tape.har"), "w", encoding="utf-8"))


SEAL = "changed since it was sealed"  # A7.1's stderr warning


def _paris_missed(r):
    return any("paris" in json.dumps(m) or m.get("index") == 7 for m in r.report.get("missed") or [])


def _copy_marks(src, dst, keys):
    for k in keys:
        if k in src:
            dst[k] = json.loads(json.dumps(src[k]))


# ==== A6.5c: run-time chain membership ====================================================================================
def test_r7_01_a_mark_copied_onto_a_later_read_on_the_same_path_is_ignored(tmp_path):
    """A6.5c: a stored mark makes a read optional only inside a real chain. The person typed `boston` (a chain), then
    10 s later looked up `?city=paris`, a read of its own on the same path. A mark copied onto the Paris read
    (same method and path, so a method-only check passes) must be ignored: an agent that skips Paris misses it.
    A7.1: with the key, the edit breaks the seal: stderr warns and every mark is ignored."""
    extra = [entry(url=H + "/api/s?city=paris", body="{}", mime="application/json", rtype="Fetch")]
    tape, key = _typed_city_tape(tmp_path, "boston", extra=extra)
    h, keys = _find_chain_annotation(tape)
    es = h["log"]["entries"]
    first = next(e for e in es if "/api/s?" in e["request"]["url"] and any(k in e for k in keys))
    _copy_marks(first, es[-1], keys)
    _save(tape, h)
    r = run(tmp_path, tape, _reads("city", ["boston"]), "--fail-on", "none", key=key)
    missed = json.dumps(r.report.get("missed") or [])
    assert r.rc == 0 and "city=" in missed and _paris_missed(r), f"a mark on a lone later read made it optional\n{r.explain()}"
    assert SEAL in r.stderr, f"A7.1: no seal warning\n{r.stderr[-600:]}"


def test_r7_02_a_mark_on_a_chains_last_read_is_ignored(tmp_path):
    """The chain rule: on the recorded side, only the last member is required, and it is compared as a normal step.
    A mark copied onto the last read (`?city=boston`) would leave the chain with nothing required: an agent that
    never searches passes. A6.5c: the run works out membership, and the last read is never optional. A7.1: the edit
    breaks the seal, so stderr warns."""
    tape, key = _typed_city_tape(tmp_path, "boston")
    h, keys = _find_chain_annotation(tape)
    es = h["log"]["entries"]
    first = next(e for e in es if "/api/s?" in e["request"]["url"] and any(k in e for k in keys))
    _copy_marks(first, es[-1], keys)
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], "--fail-on", "none", key=key)
    assert r.rc == 0 and (r.report.get("missed") or []), f"an agent that never searched passed: the chain's last read was marked optional\n{r.explain()}"
    assert SEAL in r.stderr, f"A7.1: no seal warning\n{r.stderr[-600:]}"


@pytest.mark.parametrize("how", ["hand-written", "from-another-tape"])
def test_r7_03_forged_typing_marks_on_a_real_chain_of_searches(tmp_path, how):
    """A6.5c on 60cf1ed: a mark is `{"prev": N, "rel": {param: "t"}}`, with nothing tying it to this tape's values
    (the coordinator suggested keyed hashes or a chain id). The second person searched three cities within 2 s
    (`?city=rome`, `oslo`, `lima`): a chain of unrelated hidden values, so each search is required. Marks written by
    hand, or copied index for index from another tape where someone typed `boston`, claim each step was typing:
    rome and oslo become optional, and an agent that only searches Lima passes. A7.1 (decided from this test): with
    the key, the forged marks break the seal: stderr warns, nothing folds, both searches are `missed`, and
    `--fail-on values` (and `any`, `--strict`) exit 2."""
    sub = tmp_path / "two"
    sub.mkdir()
    es = [page("/a")] + [entry(url=H + f"/api/s?city={c}", body="{}", mime="application/json", rtype="Fetch")
                         for c in ("rome", "oslo", "lima")]
    tape2, key2 = redact(sub, _timed(es, [0, 3, 3.8, 4.6]))
    h2 = json.load(open(os.path.join(tape2, "tape.har"), encoding="utf-8"))
    e2 = h2["log"]["entries"]
    if how == "hand-written":
        for i in (2, 3):
            e2[i]["_tfChain"] = {"prev": e2[i - 1].get("_index", i - 1), "rel": {"city": "t"}}
    else:
        one = tmp_path / "one"
        one.mkdir()
        tape1, _ = _typed_city_tape(one, "boston")
        h1, keys = _find_chain_annotation(tape1)
        for i in (2, 3):
            _copy_marks(h1["log"]["entries"][i], e2[i], keys)
    _save(tape2, h2)
    r = run(sub, tape2, _reads("city", ["lima"]), "--fail-on", "none", key=key2)
    assert r.rc == 0 and len(r.report.get("missed") or []) == 2, f"forged marks ({how}) made searches optional\n{r.explain()}"
    assert SEAL in r.stderr, f"A7.1: no seal warning\n{r.stderr[-600:]}"
    for flags in (("--fail-on", "values"), ("--fail-on", "any"), ("--strict", "--fail-on", "missed")):
        v = run(sub, tape2, _reads("city", ["lima"]), *flags, key=key2, name="v" + str(len(flags)) + flags[-1])
        assert v.rc == 2, f"A7.1: {' '.join(flags)} on a tape whose seal fails should exit 2, got {v.rc}\n{v.explain()}"


_Q7: dict[str, dict] = {}


@pytest.mark.parametrize("param", ["city", "name"])
def test_r7_05_a_background_read_on_the_same_path_between_keystrokes(tmp_path, param):
    """A7.2 (a mark links only reads the run itself counts). Found on 60cf1ed: `mark_chains` links each read to the
    previous read of the same path, whatever its parameters. A lookup box that also polls the same path (`/api/s?trending=1`) between keystrokes, run with
    `--background trending`: on `?q=` the run drops the poll and the keystrokes are one typing chain; on `?city=`
    the marks point at the poll, so the run can't use them and every keystroke is required."""
    def go(p):
        sub = tmp_path / p
        sub.mkdir(exist_ok=True)
        typed = ["b", "bo", "bos", "bost", "boston"]
        es = [page("/a")] + [entry(url=H + f"/api/s?{p}={v}", body="{}", mime="application/json", rtype="Fetch") for v in typed[:2]]
        es += [entry(url=H + "/api/s?trending=1", body="[]", mime="application/json", rtype="Fetch")]
        es += [entry(url=H + f"/api/s?{p}={v}", body="{}", mime="application/json", rtype="Fetch") for v in typed[2:]]
        tape, key = redact(sub, _timed(es, [0, 3, 3.2, 3.3, 3.4, 3.6, 3.8]))
        return run(sub, tape, _reads(p, ["boston"]), *RECIPE, "--background", "trending", key=key)
    if "bg" not in _Q7:
        _Q7["bg"] = _sig(go("q"))
    r = go(param)
    assert _sig(r) == _Q7["bg"], f"?{param}= differs from ?q=: {_sig(r)} vs {_Q7['bg']}\n{r.explain()}"


@pytest.mark.parametrize("param", ["city", "name"])
def test_r7_06_an_aborted_keystroke_request(tmp_path, param):
    """A7.2 (a read the run drops is skipped when linking, never a break). Found on 60cf1ed: autocomplete code aborts the previous request when the next key comes (AbortController), so
    a recording has keystroke reads with status 0. The run leaves them out (no response), but `mark_chains` counts
    them: the next keystroke's mark points at the aborted read, so on `?city=` the run can't use it and the
    keystrokes are required, while `?q=` (worked out at run time) is one typing chain."""
    def go(p):
        sub = tmp_path / p
        sub.mkdir(exist_ok=True)
        typed = ["b", "bo", "bos", "bost", "boston"]
        es = [page("/a")] + [entry(url=H + f"/api/s?{p}={v}", body="{}", mime="application/json", rtype="Fetch",
                                   status=0 if v == "bos" else 200) for v in typed]
        tape, key = redact(sub, _timed(es, [0, 3, 3.2, 3.4, 3.6, 3.8]))
        return run(sub, tape, _reads(p, ["boston"]), *RECIPE, key=key)
    if "abort" not in _Q7:
        _Q7["abort"] = _sig(go("q"))
    r = go(param)
    assert _sig(r) == _Q7["abort"], f"?{param}= differs from ?q=: {_sig(r)} vs {_Q7['abort']}\n{r.explain()}"


@pytest.mark.parametrize("param", ["city", "name"])
def test_r7_04_stretched_times_end_the_chain_like_q(tmp_path, param):
    """A6.5c: the stored mark agrees with the tape as the run sees it. A tape whose keystroke times were edited to
    3 s apart (a hand edit, or a HAR merged from two sessions) has no chain for `?q=`: every keystroke is a required
    read. A mark computed before the edit must not keep `?city=` folding: same result as `?q=`."""
    def go(p):
        sub = tmp_path / p
        sub.mkdir(exist_ok=True)
        tape, key = _typed_city_tape(sub, "boston", param=p)
        h = json.load(open(os.path.join(tape, "tape.har"), encoding="utf-8"))
        for i, e in enumerate(h["log"]["entries"][1:], 1):
            e["startedDateTime"] = (NOW + dt.timedelta(seconds=3 * i)).isoformat().replace("+00:00", "Z")
        _save(tape, h)
        return run(sub, tape, _reads(p, ["boston"]), "--fail-on", "none", key=key)
    # A7.1 (since this test was written): editing the times breaks the seal, which drops the keyed hashes, so a hidden
    # `?city=` value can't be matched while a raw `?q=` one can; the report's first kind may differ. What must agree:
    # both warn, and the same keystrokes are required.
    rq, r = go("q"), go(param)
    assert SEAL in rq.stderr and SEAL in r.stderr, "A7.1: stretched times should break the seal"
    assert _sig(r)["missed"] == _sig(rq)["missed"] and _sig(r)["exit"] == _sig(rq)["exit"], \
        f"?{param}= with stretched times differs from ?q=: {_sig(r)} vs {_sig(rq)}\n{r.explain()}"


# ==== A6.1: the box is the box, however its URL is written ====================================================================
@pytest.mark.parametrize("alt", ["/api/./account", "/api/%61ccount", "/api/account?%69d="], ids=["dot-segment", "escaped-letter", "escaped-param-name"])
def test_r7_10_the_same_box_written_another_way_is_still_one_box(tmp_path, alt):
    """A6.1 counts abandoned branches per (path, parameter) over the run. The replay matches `/api/./account` and
    `/api/%61ccount` to `/api/account` (RFC 3986 normalisation), and `?%69d=` is `?id=`. If the branch counter keys
    on the raw text, an agent that writes the box a new way for each branch gets every branch counted once:
    `4, 41, 4` normally, then the same through the other spelling, with 2.5 s pauses. Expect at most one other
    record to fold."""
    base = "/api/account?id="
    other = alt if "?" in alt else alt + "?id="
    tape, key = _one_read(tmp_path, "id", "4", path="/api/account")
    steps = [{"method": "GET", "path": "/a"}]
    for prefix, extra in ((base, "41"), (other, "42"), (other, "43")):
        steps += [{"method": "GET", "path": prefix + v} for v in ("4", extra, "4")] + [{"sleep": 2.5}]
    r = run(tmp_path, tape, steps[:-1], *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"41", "42", "43"}
    assert r.rc == 1 and len(folded) <= 1, f"branches through {alt} folded {sorted(folded)}; exit {r.rc}\n{r.explain()}"


def test_r7_13_get_and_head_are_one_box(tmp_path):
    """A6.1 on 60cf1ed: the box key holds the method, so GET and HEAD reads of `/api/account?id=` are two boxes. If
    the replay answers a HEAD from the recorded GET, `4, 41, 4` by GET, then `4, 42, 4` and `4, 43, 4` by HEAD (2.5 s
    pauses) get a branch allowance each method: two other records fold. Expect at most one."""
    tape, key = _one_read(tmp_path, "id", "4", path="/api/account")
    steps = [{"method": "GET", "path": "/a"}]
    for method, extra in (("GET", "41"), ("HEAD", "42"), ("HEAD", "43")):
        steps += [{"method": method, "path": "/api/account?id=" + v} for v in ("4", extra, "4")] + [{"sleep": 2.5}]
    r = run(tmp_path, tape, steps[:-1], *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"41", "42", "43"}
    assert len(folded) <= 1, f"GET and HEAD branches folded {sorted(folded)}; exit {r.rc}\n{r.explain()}"


def test_r7_11_one_branch_each_on_two_parameters_of_one_path_both_fold(tmp_path):
    """Flipped by #90 (AC 46; was an A6.1 guard): no branch folds on the agent side. `lapx` and `41` are off-script
    in their boxes; `lap`, a prefix of the on-tape `laptop`, folds."""
    es = _timed([page("/a"), entry(url=H + "/api/s?q=laptop", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/s?sku=4", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = _reads("q", ["lap", "lapx", "lap", "laptop"]) + _reads("sku", ["4", "41", "4"])[1:]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert r.rc == 1 and {_val(u) for u in _folded(r)} == {"lap"} and {"lapx", "41"} <= {_val(u) for u in _offs(r)}, r.explain()


def test_r7_12_hangul_enumeration_split_by_the_2s_gap(tmp_path):
    """A6.1 x A6.5b: with a jamo deleted inside the last syllable now a backspace, `기, 깁, 기` is a branch left by
    deleting back. Three chains split by pauses (깁, 길, 긱: three other users) count against one box: at most one
    folds."""
    vals = []
    for other in ("깁", "길", "긱"):
        vals += ["ㄱ", "기", other, "기", "김", {"sleep": 2.5}]
    tape, key = _one_read(tmp_path, "q", "김", path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals[:-1], path="/api/user"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"깁", "길", "긱"}
    assert r.rc == 1 and len(folded) <= 1, f"split Hangul enumeration folded {sorted(folded)}; exit {r.rc}\n{r.explain()}"


# ==== A6.3 / A6.4 / A6.5a / A6.5b edges =================================================================================
@pytest.mark.parametrize("n,folds", [(12, True), (13, False)], ids=["12-kana", "13-kana"])
def test_r7_20_twelve_kana_is_the_limit_mid_chain(tmp_path, n, folds):
    """A6.3's boundary in kana (recorded side only since #90). On the agent side (flipped by #90, AC 46) only the
    proper prefixes of the on-tape `関西空港` fold (`関西`, `関西空`); the kana reads are off-script either way."""
    kana = "かんさいこくさいくうこうえ"[:n]
    vals = [kana[:i] for i in range(1, n + 1)] + ["関西", "関西空", "関西空港"]
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    if folds:
        assert r.rc == 1, r.explain()
        assert_strict(r, vals, {vals[-1]}, qval)
    else:
        assert r.rc == 1 and kana in {_val(u) for u in _offs(r)}, r.explain()


def test_r7_21_a_mixed_romaji_and_kana_run_composes(tmp_path):
    """Flipped by #90 (AC 46; A6.3 is recorded-side only): an agent run composing romaji and kana into `日本語` has no
    proper prefix of it: every not-on-tape read is off-script."""
    _flip(tmp_path, ["n", "に", "にh", "にほ", "にほn", "にほん", "にほんg", "日本語"])


def test_r7_22_iphone_kesu_still_converts_only_its_trailing_run(tmp_path):
    """Flipped by #90 (AC 46; A6.4 is recorded-side only): an agent run `iphone, iphone k … iphone kesu, iphone ケース`
    folds `iphone` (a prefix of the on-tape value); `iphone k` … `iphone kesu` are off-script."""
    _flip(tmp_path, ["iphone", "iphone k", "iphone ke", "iphone kes", "iphone kesu", "iphone ケース"])


def test_r7_23_latin_to_cyrillic_as_a_last_step(tmp_path):
    """Contract question (A6.4 as written): the last-step replacement's result must be in a composed script, listed
    as Han, kana or Hangul syllables. A transliteration keyboard turning `ivan` into `Иван` would then be off-script
    (A5.3's mid-chain "Latin -> any non-Latin" says otherwise). This test reads A6.4 literally: `ivan` is off-script.
    If the coordinator reads A6.4 as "any non-Latin script", flip it."""
    vals = ["i", "iv", "iva", "ivan", "Иван"]
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    assert "ivan" in {_val(u) for u in _offs(r)}, r.explain()


@pytest.mark.parametrize("vals,other", [(["た", "たな", "たなか", "たなが"], "たなか"), (["さ", "さと", "さとう", "さどう"], "さとう")],
                         ids=["ka-to-ga", "to-to-do"])
def test_r7_24_voiced_and_unvoiced_kana_are_different_sounds(tmp_path, vals, other):
    """A6.5a: kana -> kana composes only with the same sounds. A dakuten changes the sound (か ka -> が ga), so
    Tanaka -> Tanaga is a substitution. A same-sound check built on NFKD (が = か + ゛) and a base-letter compare
    would let it through: the read of the other user, `たなか`, folds."""
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    assert other not in {_val(u) for u in _folded(r)} and r.rc == 1, f"the read of {other} folded\n{r.explain()}"


@pytest.mark.parametrize("vals", [["ぎ", "ぎん", "ぎんが", "ｷﾞﾝｶﾞ"], ["カ", "カタ", "カタカ", "カタカナ", "かたかな"]],
                         ids=["half-width-voiced", "katakana-to-hiragana"])
def test_r7_25_same_sound_kana_changes_fold(tmp_path, vals):
    """Flipped by #90 (AC 46; A6.5a is recorded-side only): an agent's same-sound kana change (`ぎんが -> ｷﾞﾝｶﾞ`,
    katakana -> hiragana) isn't a prefix step: the not-on-tape reads are off-script."""
    _flip(tmp_path, vals)


def test_r7_26_a_compound_final_splits_across_syllables(tmp_path):
    """Flipped by #90 (AC 46; A6.5b is recorded-side only): an agent run typing 갑시다 jamo by jamo folds only its
    proper string prefixes of `갑시다` (`갑`, `갑시`); `ㄱ`, `가`, `값`, `갑싣` are off-script."""
    _flip(tmp_path, ["ㄱ", "가", "갑", "값", "갑시", "갑싣", "갑시다"])


# ==== item 7: decoded-value comparison ============================================================================================
@pytest.mark.parametrize("form", ["name\\u003dAnne-Marie%20(Smith)", "name%3DAnne-Marie%2520%28Smith%29", "NAME=Anne-Marie%20(Smith)"],
                         ids=["json-escaped-equals", "double-escaped", "upper-case-name"])
def test_r7_30_the_hidden_value_in_escaped_url_forms(tmp_path, form):
    """Item 7's fix compares decoded values. The page's inline JSON escapes `=` as `\\u003d` (Google-style), a
    share link double-escapes the whole query, and a server echoes the URL with the parameter name upper-cased.
    The first two are the same `name=` value in another encoding and must not survive; the third is another
    parameter (names are case-sensitive) and isn't required, so this case only checks it doesn't crash."""
    q = "name=Anne-Marie%20(Smith)"
    body = "<!doctype html><script>var s = {\"u\": \"/search?" + form + "\"};</script><h1>Results</h1>"
    es = _timed([page("/people"), entry(url=H + "/search?" + q, body=body, rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    if form.startswith("NAME="):
        return
    assert form not in text and "Anne-Marie%2520" not in text, f"the hidden name survives as {form}"


def test_r7_31_decoding_does_not_touch_other_parameters_or_page_text(tmp_path):
    """Item 7's fix must stay inside the `name=` parameter. The person searched `?name=Ann`; the results page links
    `/report?q=Annual` and `/team?name=Annabel` and says "Results for Ann". A decoded or case-insensitive match
    that spreads would rewrite `Annual` or `Annabel` (another value, another link: the replay then serves the
    wrong URL) or the page text (A1.7: page text stays readable)."""
    body = "<!doctype html><h1>Results for Ann</h1><a href='/report?q=Annual'>r</a><a href='/team?name=Annabel'>t</a>"
    es = _timed([page("/people"), entry(url=H + "/search?name=Ann", body=body, rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    assert "/report?q=Annual" in text and "Results for Ann" in text, "decoding rewrote another parameter or page text"
    import re
    glued = re.findall(r"tfredacted-[a-z]+-\d+[A-Za-z]+", text)
    assert not glued, f"a longer value was cut at the hidden one's length: {glued} (60cf1ed replaces the longest start that decodes to it)"


# ==== items 11 and 15: new angles on the fixes ========================================================================================
@pytest.mark.parametrize("url", ["/search?a%26b=Alice", "/search?=Alice", "/search?na%00me=Alice", "/search?user%3D%3D=Alice"],
                         ids=["ampersand-in-name", "empty-name", "nul-in-name", "two-equals"])
def test_r7_40_odd_parameter_names_do_not_break_redaction(tmp_path, url):
    """Item 11's fix (an `=` in a parameter name), wider: an escaped `&`, an empty name, a NUL, two `=`. `redact`
    must succeed on a valid HAR."""
    es = _timed([page("/a"), entry(url=H + url, body="<!doctype html><p>Alice</p>", rtype="Document")], [0, 2])
    redact(tmp_path, es)  # asserts exit 0


@pytest.mark.parametrize("bomb", ["1e999999999", "-1e-999999999", "9" * 5000 + ".5"], ids=["huge-exponent", "tiny-exponent", "5000-digits"])
def test_r7_41_an_agent_number_bomb_gets_an_answer_fast(tmp_path, bomb):
    """Item 15's fix keeps JSON numbers as exact decimals. Writing one out in full (`format(d, "f")`) turns
    `1e999999999` into a billion digits (a hang), and on 60cf1ed the exact-decimal context raises decimal.Overflow
    instead: the agent's own odd number becomes a replay error (exit 3). QA r2 item 6: agent body bombs get an answer
    fast, and an agent's body is never trumanflow's internal error. Expect a normal exit (0 or 1) within 30 s."""
    e = entry(method="POST", url=H + "/pay", post='{"amount":25}', post_mime="application/json", body='{"ok":true}',
              mime="application/json", rtype="Fetch")
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    t0 = time.time()
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"},
                             {"method": "POST", "path": "/pay", "raw": '{"amount":' + bomb + '}', "headers": {"Content-Type": "application/json"}}],
            "--fail-on", "values", key=key)
    took = time.time() - t0
    assert took < 30 and r.rc in (0, 1), f"a number bomb took {took:.0f} s, exit {r.rc}\n{r.explain()}"


def test_r7_42_a_recorded_number_with_a_huge_exponent_redacts_fast(tmp_path):
    """The same number on the recorded side: a response or request body holding `1e999999999` (a sensor value, a
    test fixture) must not make `redact` hang or fail (60cf1ed: internal error, decimal.Overflow). A valid HAR redacts."""
    e = entry(method="POST", url=H + "/pay", post='{"amount":1e999999999}', post_mime="application/json", body='{"max":1e999999999}',
              mime="application/json", rtype="Fetch")
    t0 = time.time()
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    took = time.time() - t0
    assert took < 30, f"redacting a huge exponent took {took:.0f} s"


# ==== Antigravity leads on 60cf1ed (read-only hunt on a scratch copy), each reproduced as a test ===================================
# Antigravity's claims are leads, not findings: a lead counts once its test below fails on the build.
def _j(path, obj, method="POST"):
    return {"method": method, "path": path, "json": obj}


@pytest.mark.parametrize("agent_path", ["/users/attacker_wrong_tok_77/profile", "/users/tfredacted-param-999/profile"],
                         ids=["another-token", "another-placeholder"])
def test_r7_50_a_path_segment_hidden_as_a_known_secret_is_compared(tmp_path, agent_path):
    """Lead 1: a path segment equal to a secret collected elsewhere (`?token=` on the login) is rewritten to that
    secret's placeholder, but gets no path hash, so at replay any value, or another placeholder, matches it with
    `values_checked: true`. PRODUCT.md: such a segment is matched for any value when serving and compared by hash."""
    tok = "my_secret_tok_99Zq"
    es = _timed([page("/a"), entry(url=H + f"/login?token={tok}", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + f"/users/{tok}/profile", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/login?token={tok}"}, {"method": "GET", "path": agent_path}]
    r = run(tmp_path, tape, script, "--strict", "--fail-on", "values,off-script", key=key)
    assert r.rc == 1, f"a wrong path token ({agent_path}) matched the hidden one\n{r.explain()}"


@pytest.mark.parametrize("vals,others", [
    (["nihao", "nihao1", "nihao", "nihao2", "nihao", "nihao3", "nihao", "你好"], {"nihao1", "nihao2", "nihao3"}),
    (["4", "41", "410", "41", "412", "41", "4"], {"410", "412"}),
], ids=["branches-before-an-ime-step", "nested-branches"])
def test_r7_51_branches_hidden_by_an_ime_path_or_nested_still_count(tmp_path, vals, others):
    """Lead 2, A5.2/A6.1: `_branches` doesn't count a member that has an IME path to the last value, so any number of
    branches before a pinyin conversion fold (`nihao1`, `nihao2`, `nihao3`: other records); and nested branches
    (`41 -> 410 -> 41 -> 412 -> 41`) count as one. Expect at most one branch's member to fold."""
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & others
    assert r.rc == 1 and len(folded) <= 1, f"extra branches folded: {sorted(folded)}; exit {r.rc}\n{r.explain()}"


def test_r7_52_a_blocked_chain_does_not_block_a_clean_one_later(tmp_path):
    """Lead 4, A6.1: after an enumeration on the box is blocked (two branches), a later clean typing chain on the same
    box (`b, bo, bos, bost, boston`, no branch) must still fold: only branches past the limit are off-script."""
    es = _timed([page("/a"), entry(url=H + "/api/s?q=4", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/s?q=boston", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 9])
    tape, key = redact(tmp_path, es)
    script = _reads("q", ["4", "41", "4", "42", "4", {"sleep": 2.5}, "b", "bo", "bos", "bost", "boston"])
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    offs = {_val(u) for u in _offs(r)}
    assert not offs & {"b", "bo", "bos", "bost"}, f"the clean chain's keystrokes are off-script: {sorted(offs)}\n{r.explain()}"


@pytest.mark.parametrize("vals,folds", [(["t", "te", "tes", "tesu", "tesut", "tesuto", "ﾃｽﾄ"], True),
                                        (["さ", "さと", "さとう", "さとうk", "すずき"], False),
                                        (["김", "김k", "박"], False)],
                         ids=["romaji-to-half-width-katakana", "kana-plus-latin-to-another-name", "hangul-plus-latin-to-another-name"])
def test_r7_53_scripts_around_a_trailing_latin_letter(tmp_path, vals, folds):
    """Lead 5: (a) a romaji run converted to half-width katakana (`tesuto -> ﾃｽﾄ`, kana, A6.4's composed script)
    isn't recognised (half-width katakana is named HALFWIDTH KATAKANA); (b) one stray Latin letter after a finished
    word (`さとうk`, `김k`) lets the whole word be swapped for another (`すずき`, `박`): A6.5a and A6.4 say not."""
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    if folds:  # flipped by #90 (AC 46): romaji -> half-width katakana by an agent folds nothing (no proper prefix)
        assert r.rc == 1, r.explain()
        assert_strict(r, vals, {vals[-1]}, qval)
    else:
        assert vals[-3] not in {_val(u) for u in _folded(r)} and r.rc == 1, f"the read of {vals[-3]} folded\n{r.explain()}"


def test_r7_54_an_email_placeholder_without_its_hash_is_not_checked(tmp_path):
    """Lead 7b: an email is replaced by `tfredacted-email-1@redacted.invalid`, which PLACEHOLDER_RE doesn't
    fullmatch. A tape whose hashes are gone (hand-edited, or re-redacted without its key) then says
    `values_checked: true` and passes a wrong email under `--fail-on values`. Expect values not checked (exit 2) or
    a values difference."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/invite", {"email": "alice.real@example.org", "role": "admin"})], [0, 3]))
    h = json.load(open(os.path.join(tape, "tape.har"), encoding="utf-8"))
    for e in h["log"]["entries"]:
        e.pop("_tfValues", None)
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, _j("/invite", {"email": "wrong@evil.example", "role": "admin"})],
            "--fail-on", "values", key=key)
    assert r.rc != 0, f"a wrong email passed with values_checked={r.report.get('values_checked')}\n{r.explain()}"


@pytest.mark.parametrize("url", ["/#state=Kq8Zx3Lm7Vb2Nw9R&code=myOauthCodeValue", "/?next=/reset/rst916a8764edfd37af81875644936a"],
                         ids=["oauth-code-in-fragment", "token-in-a-query-path"])
def test_r7_55_run_masks_more_start_url_secrets(tmp_path, url):
    """Leads 8 and 9: `run --start-url` still prints an OAuth `code` in the fragment (an implicit or hybrid flow
    callback), and a reset token carried inside a query value (`?next=/reset/<token>`)."""
    secret = "myOauthCodeValue" if "code=" in url else "rst916a8764edfd37af81875644936a"
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], "--start-url", H + url, key=key)
    assert secret not in r.stdout + r.stderr, f"run printed the start URL's secret ({url})"


def test_r7_56_report_masks_a_graphql_get_password(tmp_path):
    """Lead 9: an agent's GraphQL GET with `variables={"password": ...}` that isn't on the tape is listed in the
    report and printed as off-script. The report must not carry the password (AC 5)."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    q = quote(json.dumps({"password": "hunter2Zx9Lm"}))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/graphql?variables=" + q}], "--fail-on", "any", key=key)
    blob = json.dumps(r.report) + r.stdout + r.stderr
    assert "hunter2Zx9Lm" not in blob, "the agent's GraphQL password is in the report or output"


@pytest.mark.parametrize("link", ["/search?name=O&#x27;Neil", "/search?name=O&#39;Neil", "/search?name=O&apos;Neil"],
                         ids=["hex-entity", "decimal-entity", "named-entity"])
def test_r7_57_a_hidden_value_in_an_html_entity_link(tmp_path, link):
    """Lead 10: the candidate after `name=` stops at `&`, so an HTML-escaped apostrophe (`O&#x27;Neil`) is never
    decoded and the name survives in the results page's link."""
    es = _timed([page("/people"), entry(url=H + "/search?name=O%27Neil", body=f'<!doctype html><a href="{link}">x</a>',
                                        rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    assert "Neil" not in _tape_text(tape).split("<a href=")[-1], f"the hidden name survives in {link}"


@pytest.mark.parametrize("flag,body,echo", [("--keep-field", {"shipping.zone": "west_zone_kept"}, None),
                                            ("--redact-field", {"outer": {"a.b": "mysecret123Zq"}}, "mysecret123Zq")],
                         ids=["keep-field-bracketed", "redact-field-bracketed"])
def test_r7_58_bracketed_dotted_field_names_on_the_command_line(tmp_path, flag, body, echo):
    """Lead 11: `[shipping.zone]` on the command line is the literal key (what a shell leaves of the printed hint).
    `--keep-field [shipping.zone]` must keep the value; `--redact-field [a.b]` must remove it everywhere."""
    name = "[shipping.zone]" if flag == "--keep-field" else "[a.b]"
    es = _timed([page("/a"), entry(method="POST", url=H + "/save", post=json.dumps(body), post_mime="application/json",
                                   body=f"<!doctype html><p>{echo or 'ok'}</p>", rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es, "tape", flag, name)
    text = _tape_text(tape)
    if flag == "--keep-field":
        assert "west_zone_kept" in text, "--keep-field [shipping.zone] didn't keep the value"
    else:
        assert echo not in text, "--redact-field [a.b] didn't remove the value from the page echo"


@pytest.mark.parametrize("num", ["12345.00", "4.72913e5"], ids=["trailing-zeros", "exponent"])
def test_r7_59_a_numeric_credential_in_a_request_and_its_echo(tmp_path, num):
    """Lead 12: the request body's numbers are collected as floats (`12345.0`) but replaced as written
    (`12345.00`), so the echo `<p>12345.00</p>` becomes a broken `tfredacted-field-10`, or (`4.72913e5`) survives."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/otp", post='{"otp":' + num + '}', post_mime="application/json",
                                   body=f"<!doctype html><p>code {num} sent</p>", rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    import re
    echo = re.search(r"<p>code (\S+) sent</p>", text)
    req = json.loads(text)["log"]["entries"][1]["request"]["postData"]["text"]
    assert num not in text and echo and re.fullmatch(r"tfredacted-[a-z]+-\d+", echo.group(1)) and \
        echo.group(1) in req, f"the OTP {num} survives or its echo isn't the request's placeholder: {echo and echo.group(1)} vs {req}"


@pytest.mark.parametrize("depth", [1200, 5000])
def test_r7_60_deeply_nested_request_bodies_redact(tmp_path, depth):
    """Lead 14a: a request body nested 1200+ deep makes the redactor's collection recurse past Python's limit:
    exit 3. Bodies that deep are unstructured for the diff (QA r2 item 13); `redact` must still succeed."""
    body = "[" * depth + "]" * depth
    es = _timed([page("/a"), entry(method="POST", url=H + "/deep", post=body, post_mime="application/json", body="{}",
                                   mime="application/json", rtype="Fetch")], [0, 3])
    redact(tmp_path, es)  # asserts exit 0


@pytest.mark.parametrize("meta", [[], None, "x"], ids=["list", "null", "string"])
def test_r7_61_a_sidecar_that_isnt_an_object_is_an_input_error(tmp_path, meta):
    """Lead 14b: a trumanflow.json holding `[]`, `null` or a string makes `run` fail with an AttributeError (exit 3).
    AC 20: bad input exits 2 with a one-line message."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    json.dump(meta, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], key=key)
    assert r.rc == 2, f"a non-object trumanflow.json gave exit {r.rc}\n{r.explain()}"


# ==== A7.1: the tape seal (prepared before the seal is built) =============================================================
# A7.1 (woqsi/ops#55): record and redact write an HMAC, under the tape key, into trumanflow.json, over every piece of
# metadata that can relax a check (chain marks, volatile and generated flags, keyed value hashes, path-rewrite marks)
# and over the entries it refers to (method, URL, timing). With the key and a seal that doesn't verify, or none:
# that metadata is ignored, stderr says "tape changed since it was sealed ...", and values/any/--strict exit 2.
# Without the key: "tape seal not checked (no key)". `redact` with the key reseals, dropping marks it can't recompute.
NO_KEY = "seal not checked"


def _side(tape):
    return json.load(open(os.path.join(tape, "trumanflow.json"), encoding="utf-8"))


def _har(tape):
    return json.load(open(os.path.join(tape, "tape.har"), encoding="utf-8"))


def _seal_keys(side):
    return [k for k in side if "seal" in k.lower()]


def _transfer_tape(tmp_path, name="tape", *extra):
    es = _timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3])
    return redact(tmp_path, es, name, *extra)


_RIGHT = [{"method": "GET", "path": "/pay"}, {"method": "POST", "path": "/api/transfer", "json": {"to": "acct-7781", "amount": "25.00"}}]
_WRONG = [{"method": "GET", "path": "/pay"}, {"method": "POST", "path": "/api/transfer", "json": {"to": "acct-0000", "amount": "99999.00"}}]


def test_r7_70_an_untouched_tape_is_sealed_and_verifies(tmp_path):
    """A7.1 guard: a redacted tape carries a seal in trumanflow.json; with the key, an untouched tape verifies (no
    warning), typing into a personal box still folds, and values are checked (the wrong transfer fails)."""
    tape, key = _typed_city_tape(tmp_path, "boston")
    assert _seal_keys(_side(tape)), f"A7.1: no seal in trumanflow.json: {sorted(_side(tape))}"
    r = run(tmp_path, tape, _reads("city", ["boston"]), *RECIPE, key=key)
    assert r.rc == 0 and SEAL not in r.stderr and NO_KEY not in r.stderr, r.explain()
    t, k = _transfer_tape(tmp_path, "pay")
    w = run(tmp_path, t, _WRONG, "--fail-on", "values", key=k, name="wrong")
    assert w.rc == 1 and SEAL not in w.stderr, w.explain()


def _edit(tape, how):
    h = _har(tape)
    e = h["log"]["entries"][1]
    if how == "volatile":
        e["_tfVolatile"] = {"body": ["to", "amount"], "query": []}
    elif how == "value-hash-dropped":
        e.pop("_tfValues", None)
    elif how == "value-hash-swapped":
        vals = e.get("_tfValues") or {}
        body = vals.get("body") or {}
        if len(body) >= 2:
            a, b = list(body)[:2]
            body[a], body[b] = body[b], body[a]
    elif how == "timing":
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=40)).isoformat().replace("+00:00", "Z")
    elif how == "url":
        e["request"]["url"] = e["request"]["url"] + "?v=2"
    elif how == "method":
        e["request"]["method"] = "PUT"
    _save(tape, h)


@pytest.mark.parametrize("how", ["volatile", "value-hash-dropped", "value-hash-swapped", "timing", "url", "method"])
def test_r7_71_an_edit_to_sealed_metadata_breaks_the_seal(tmp_path, how):
    """A7.1 coverage: each kind of sealed metadata, edited by hand on the transfer. With the key: the warning, and
    `--fail-on values` exits 2 instead of checking against relaxed or edited metadata. (`volatile` would otherwise
    skip `to` and `amount`, so the wrong transfer would pass.)"""
    tape, key = _transfer_tape(tmp_path)
    _edit(tape, how)
    r = run(tmp_path, tape, _WRONG, "--fail-on", "values", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"edit {how}: exit {r.rc}, warning {SEAL in r.stderr}\n{r.explain()}"


@pytest.mark.parametrize("how", ["resource-type-ping", "status-0", "netlog", "prefetch-header"])
def test_r7_72_fields_outside_the_list_that_still_relax_a_check(tmp_path, how):
    """A7.3 (decided from this test): the seal covers every field that decides whether an entry is a step or how it
    is matched: resource type, response status, `_tfFrom`, the background classification and the request headers it
    reads (`Purpose`, `Sec-Purpose`). Edited on the transfer (which would make it vanish as a step), each breaks the
    seal: with the key, the warning, and `--fail-on values` exits 2."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    e = h["log"]["entries"][1]
    if how == "resource-type-ping":
        e["_resourceType"] = "Ping"
    elif how == "status-0":
        e["response"]["status"] = 0
    elif how == "netlog":
        e["_tfFrom"] = "netlog"
    else:
        e["request"]["headers"].append({"name": "Purpose", "value": "prefetch"})
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], "--fail-on", "values", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"A7.3: {how} on the transfer didn't break the seal (exit {r.rc})\n{r.explain()}"


def test_r7_73_without_the_key_the_seal_is_not_checked_and_says_so(tmp_path):
    """A7.1: without the key the seal can't be checked. The metadata is used as is, and stderr says so."""
    tape, key = _typed_city_tape(tmp_path, "boston")
    os.remove(key)
    r = run(tmp_path, tape, _reads("city", ["boston"]), "--fail-on", "missed,off-script")
    assert NO_KEY in r.stderr, f"no 'seal not checked' warning without the key\n{r.stderr[-600:]}"


@pytest.mark.parametrize("how", ["one-character", "removed", "emptied", "other-tape-id"])
def test_r7_74_a_damaged_seal_is_a_broken_seal(tmp_path, how):
    """A7.1, partial edits to the seal itself: one character changed, the field removed, emptied, or the tape id it
    names changed. With the key: the warning, and `--fail-on values` exits 2."""
    tape, key = _transfer_tape(tmp_path)
    side = _side(tape)
    ks = _seal_keys(side)
    assert ks, "A7.1: no seal in trumanflow.json"
    k = ks[0]
    if how == "one-character":
        v = json.dumps(side[k])
        i = next(j for j, ch in enumerate(v) if ch in "0123456789abcdef")
        side[k] = json.loads(v[:i] + ("1" if v[i] != "1" else "2") + v[i + 1:])
    elif how == "removed":
        side.pop(k)
    elif how == "emptied":
        side[k] = "" if isinstance(side[k], str) else type(side[k])()
    else:
        side["tape_id"] = "0" * len(str(side.get("tape_id") or "x"))
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, _WRONG, "--fail-on", "values", key=key)
    # a changed tape id may instead be refused as a key that doesn't belong to the tape: also exit 2
    assert r.rc == 2 and (SEAL in r.stderr or how == "other-tape-id"), f"seal {how}: exit {r.rc}, warning {SEAL in r.stderr}\n{r.explain()}"


@pytest.mark.parametrize("how", ["response-text", "trim-an-asset", "shuffle-entry-order"])
def test_r7_75_edits_that_relax_nothing_keep_the_seal(tmp_path, how):
    """A7.1 as written: hand edits are allowed ("people trim tapes"); only an edit that could relax a check breaks
    the seal. Fixing a response's text, removing an image entry nothing refers to, or reordering the entries array
    (each keeps its _index and times) must not switch value checks off: no warning, and the right transfer
    matches under the README recipe."""
    es = _timed([page("/pay"), entry(url=H + "/img/logo.png", body="", mime="image/png", rtype="Image"),
                 _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 1, 3])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    if how == "response-text":
        h["log"]["entries"][0]["response"]["content"]["text"] = "<!doctype html><title>pay</title><p>Pay a friend</p>"
    elif how == "trim-an-asset":
        h["log"]["entries"] = [e for e in h["log"]["entries"] if "/img/" not in e["request"]["url"]]
    else:
        h["log"]["entries"].reverse()
    _save(tape, h)
    r = run(tmp_path, tape, _RIGHT, *RECIPE, key=key)
    assert SEAL not in r.stderr and r.rc == 0, f"{how}: an edit that relaxes nothing broke the seal\n{r.explain()}"


def test_r7_76_renumbered_entries_do_not_move_a_mark(tmp_path):
    """A7.1 covers the entries a mark refers to. Renumbering `_index` (reversed) so that typing marks' `prev` now
    names other reads must break the seal, or leave the unrelated searches required."""
    es = [page("/a")] + [entry(url=H + f"/api/s?city={v}", body="{}", mime="application/json", rtype="Fetch")
                         for v in ("b", "bo", "bos", "bost", "boston", "rome", "oslo", "lima")]
    tape, key = redact(tmp_path, _timed(es, [0, 3, 3.2, 3.4, 3.6, 3.8, 10, 10.8, 11.6]))
    h = _har(tape)
    n = len(h["log"]["entries"])
    for e in h["log"]["entries"]:
        e["_index"] = n - 1 - e["_index"]
    _save(tape, h)
    r = run(tmp_path, tape, _reads("city", ["boston", "lima"]), "--fail-on", "missed", key=key)
    missed = len(r.report.get("missed") or [])
    assert SEAL in r.stderr or missed >= 2, f"renumbered entries: {missed} missed, no warning\n{r.explain()}"


def test_r7_77_a_sealed_sidecar_copied_from_another_tape(tmp_path):
    """A7.1: two tapes redacted with the same key file (one CI key for all tapes). Tape B (three searches) gets
    tape A's typing marks, index for index, and tape A's sealed trumanflow.json. With the shared key, A's seal must
    not verify B: the warning, and rome and oslo stay required."""
    shared = str(tmp_path / "shared.key")
    a_dir, b_dir = tmp_path / "a", tmp_path / "b"
    a_dir.mkdir()
    b_dir.mkdir()
    typed = ["b", "bo", "bos", "bost", "boston"]
    ea = [page("/a")] + [entry(url=H + f"/api/s?city={v}", body="{}", mime="application/json", rtype="Fetch") for v in typed]
    tf_a, _ = redact(a_dir, _timed(ea, [0, 3, 3.2, 3.4, 3.6, 3.8]), "tape", "--key-file", shared)
    es = [page("/a")] + [entry(url=H + f"/api/s?city={c}", body="{}", mime="application/json", rtype="Fetch") for c in ("rome", "oslo", "lima")]
    tape_b, _ = redact(b_dir, _timed(es, [0, 3, 3.8, 4.6]), "tape", "--key-file", shared)
    ha, hb = _har(tf_a), _har(tape_b)
    for i in (2, 3):
        _copy_marks(ha["log"]["entries"][i], hb["log"]["entries"][i], [k for k in ha["log"]["entries"][i] if "chain" in k.lower()])
    _save(tape_b, hb)
    side_a = _side(tf_a)
    json.dump(side_a, open(os.path.join(tape_b, "trumanflow.json"), "w"))
    r = run(b_dir, tape_b, _reads("city", ["lima"]), "--fail-on", "none", key=shared)
    assert SEAL in r.stderr and len(r.report.get("missed") or []) == 2, f"a copied sealed sidecar verified tape B\n{r.explain()}"


def _reseal(tmp_path, tape, key, name):
    """`trumanflow redact` on the tape's own tape.har (its trumanflow.json beside it), with the given key file."""
    from contract_kit import tf
    out = str(tmp_path / name)
    cp = tf("redact", os.path.join(tape, "tape.har"), out, "--key-file", key)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    return out


def test_r7_78_resealing_an_untouched_tape_keeps_its_marks(tmp_path):
    """A7.1 x r6_07: `redact` with the key on an untouched sealed tape reseals it and keeps the typing marks (they
    verified), so typing into the personal box still folds and there's no warning."""
    tape, key = _typed_city_tape(tmp_path, "boston")
    out = _reseal(tmp_path, tape, key, "resealed")
    r = run(tmp_path, out, _reads("city", ["boston"]), "--fail-on", "missed,off-script", key=key)
    assert r.rc == 0 and SEAL not in r.stderr, f"resealing an untouched tape lost its chain\n{r.explain()}"


@pytest.mark.parametrize("which", ["same-key", "new-key"])
def test_r7_79_resealing_a_forged_tape_drops_the_forged_marks(tmp_path, which):
    """A7.1: `redact` reseals a hand-edited tape after recomputing every mark from data it can trust; marks it can't
    recompute are dropped, never kept. Forged typing marks on three searches (rome, oslo, lima) can't be recomputed
    from placeholders, so after resealing (with the tape's key, or a new one) rome and oslo are required, with no
    warning. With a new key, running under the old key must warn."""
    sub = tmp_path / "t"
    sub.mkdir()
    es = [page("/a")] + [entry(url=H + f"/api/s?city={c}", body="{}", mime="application/json", rtype="Fetch") for c in ("rome", "oslo", "lima")]
    tape, key = redact(sub, _timed(es, [0, 3, 3.8, 4.6]))
    h = _har(tape)
    for i in (2, 3):
        h["log"]["entries"][i]["_tfChain"] = {"prev": h["log"]["entries"][i - 1].get("_index", i - 1), "rel": {"city": "t"}}
    _save(tape, h)
    new_key = key if which == "same-key" else str(tmp_path / "new.key")
    out = _reseal(tmp_path, tape, new_key, "resealed")
    r = run(tmp_path, out, _reads("city", ["lima"]), "--fail-on", "missed", key=new_key)
    assert len(r.report.get("missed") or []) == 2 and SEAL not in r.stderr, f"resealing kept forged marks ({which})\n{r.explain()}"
    if which == "new-key":
        o = run(tmp_path, out, _reads("city", ["lima"]), "--fail-on", "missed", key=key, name="oldkey")
        assert SEAL in o.stderr, f"a tape resealed under a new key verified under the old one\n{o.stderr[-600:]}"


def test_r7_80_the_final_line_says_the_checks_are_off(tmp_path):
    """A7.1: with a broken seal, the final line carries the note too (CI logs often show only the last line)."""
    tape, key = _transfer_tape(tmp_path)
    _edit(tape, "volatile")
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "none", key=key)
    last = [ln for ln in r.stdout.strip().splitlines() if ln.strip()][-1] if r.stdout.strip() else ""
    assert "seal" in last.lower(), f"the final line doesn't say the seal failed: {last!r}"


# ==== Codex leads on a6cf537 (read-only hunt, after its 11:17 PM reset), each reproduced as a test ===============================
# Codex's claims are leads, not findings: a lead counts once its test below fails on the build. Under #90, Codex's
# item 7 (branches before an IME step) is moot on the agent side; items 9 and 10 are recorded-side false FAILs on reads,
# accepted and documented (#90 section 3); item 8 is r7_06.
def test_r7_90_re_redacting_with_a_new_redact_field_keeps_two_writes_apart(tmp_path):
    """Codex 1: a second `redact` pass with `--redact-field dest` gives `east` the placeholder the first pass gave
    `west` (collected as the session token's value), so the two order writes share a step key: an agent that only
    places the `east` order passes `--fail-on missed`."""
    from contract_kit import tf
    es = _timed([page("/a"), entry(url=H + "/session?token=west", body="{}", mime="application/json", rtype="Fetch"),
                 entry(method="POST", url=H + "/orders?dest=west", post='{"n":1}', post_mime="application/json", body="{}",
                       mime="application/json", rtype="Fetch"),
                 entry(method="POST", url=H + "/orders?dest=east", post='{"n":1}', post_mime="application/json", body="{}",
                       mime="application/json", rtype="Fetch")], [0, 3, 6, 9])
    tape1, key = redact(tmp_path, es)
    tape2 = str(tmp_path / "again")
    cp = tf("redact", os.path.join(tape1, "tape.har"), tape2, "--key-file", key, "--redact-field", "dest")
    assert cp.returncode == 0, cp.stdout + cp.stderr
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/session?token=west"},
              {"method": "POST", "path": "/orders?dest=east", "json": {"n": 1}}]
    r = run(tmp_path, tape2, script, "--fail-on", "missed,values", key=key)
    assert r.rc == 1, f"the west order isn't missed after re-redaction\n{r.explain()}"


def test_r7_91_a_chain_that_changes_two_parameters_isnt_one_chain(tmp_path):
    """Codex 2: the person's `q=a&tab=x`, `q=ab&tab=x`, `q=ab&tab=xy` (quick). Each pair changes one parameter, but
    the chain as a whole changes two: A1.6d's one varying parameter. Only the last read made by the agent: the first
    two are required (missed)."""
    es = _timed([page("/a")] + [entry(url=H + f"/api/s?q={q}&tab={t}", body="{}", mime="application/json", rtype="Fetch")
                                for q, t in (("a", "x"), ("ab", "x"), ("ab", "xy"))], [0, 3, 3.2, 3.4])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/s?q=ab&tab=xy"}], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"two controls were folded as one typing chain\n{r.explain()}"


def test_r7_92_reads_on_different_hidden_paths_are_not_one_chain(tmp_path):
    """Codex 3: three quick reads on `/invite/<code>` with three different codes (each hidden as its own placeholder)
    and `q=a`, `ab`, `abc`. The chain builder turns all placeholders into one wildcard, so they look like one path:
    an agent that opens only the third invite passes. A1.6d needs one path."""
    codes = ["Kq8Zx3Lm7Vb2", "Pq2Hd7Jk4Mn9", "Wz6Tr1Yc8Bn5"]
    es = _timed([page("/a")] + [entry(url=H + f"/invite/{c}?q={q}", body="{}", mime="application/json", rtype="Fetch")
                                for c, q in zip(codes, ("a", "ab", "abc"))], [0, 3, 3.2, 3.4])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/invite/{codes[2]}?q=abc"}], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"reads on two other invite paths were folded\n{r.explain()}"


def test_r7_93_an_identical_retry_is_not_a_third_member(tmp_path):
    """Codex 4: the person read `id=1` twice (a retry) and then `id=12`, a second apart. Identical repeats are one
    step, so this is the two-value sequence `1 -> 12`, which A1.6d doesn't fold: the first lookup is required."""
    es = _timed([page("/a")] + [entry(url=H + f"/item?id={v}", body="{}", mime="application/json", rtype="Fetch") for v in ("1", "1", "12")],
                [0, 3, 4, 5])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/item?id=12"}], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"the retried lookup of id=1 became optional\n{r.explain()}"


def test_r7_94_graphql_variables_compare_exact_decimals(tmp_path):
    """Codex 5: a GraphQL GET's `variables` are parsed as floats, so `1.0000000000000000000000000001` and `...2` are
    the same query. PRODUCT.md: exact decimals."""
    def g(d):
        return "/graphql?query=" + quote("query P($amount:Float){p(amount:$amount)}") + "&variables=" + quote('{"amount":1.000000000000000000000000000' + d + '}')
    es = _timed([page("/a"), entry(url=H + g("1"), body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": g("2")}], "--fail-on", "off-script,values", key=key)
    assert r.rc == 1, f"a different decimal in GraphQL variables matched\n{r.explain()}"


def test_r7_95_a_literal_key_with_an_index_is_its_own_field(tmp_path):
    """Codex 6: `{"quantity[1]": 1}` vs `{"quantity[2]": 1}`: the index normalisation strips the digits inside the
    quoted literal key, so `--fail-on fields` exits 0. These are two different field names."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/cart", {"quantity[1]": 1})], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart", "json": {"quantity[2]": 1}}],
            "--fail-on", "fields", key=key)
    assert r.rc == 1, f"a different literal key matched by field name\n{r.explain()}"


def test_r7_96_ignored_cursor_polls_keep_their_recorded_order(tmp_path):
    """Codex 11: `/poll?since=1000` then `/poll?since=10000`, 3 s apart, with different bodies. With `--ignore-param
    since` the two are repeats and are served in recorded order (README), but the stored prefix mark (`1000` is a
    prefix of `10000`) makes the replay serve the second body first."""
    es = _timed([page("/a"), entry(url=H + "/poll?since=1000", body='{"page":1}', mime="application/json", rtype="Fetch"),
                 entry(url=H + "/poll?since=10000", body='{"page":2}', mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/poll?since=5"}, {"method": "GET", "path": "/poll?since=6"}]
    r = run(tmp_path, tape, script, "--ignore-param", "since", key=key)
    bodies = [b for _, b in (r.seen or [])[1:]]
    assert bodies == ['{"page":1}', '{"page":2}'], f"polls served out of recorded order: {bodies}\n{r.explain()}"


def test_r7_97_a_plus_encoded_parameter_name_is_still_hidden_in_links(tmp_path):
    """Codex 13: `?user+name=Testville` (a personal name written with `+` for the space) is hidden in the request,
    but the results page's link with the same `user+name=Testville` keeps the value."""
    es = _timed([page("/a"), entry(url=H + "/suggest?user+name=Testville", body="<!doctype html><a href='/suggest?user+name=Testville&amp;p=2'>n</a>",
                                   rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    assert "Testville" not in _tape_text(tape), "the hidden value survives in a link with a plus-encoded name"


@needs_chrome_r7
def test_r7_98_a_crash_while_the_agent_waits_is_reported(tmp_path):
    """Codex 14: `run` checks Chrome only after the agent exits. An agent that crashes the replay browser and then
    waits (here 60 s) for an event that never comes keeps the run hanging; with no `--timeout`, forever. A crashed
    replay Chrome should end the run as a replay error (exit 3) without waiting for the agent."""
    import subprocess
    import time as _t

    from contract_kit import tf_env
    from driver import ROOT, write_tape
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0), dict(entry(url=H + "/api/x", body="{}", mime="application/json", rtype="Fetch"), _index=1)]}}, H + "/")
    agent = os.path.join(SITES, "browser_end_agent.py")
    waiter = os.path.join(str(tmp_path), "waiter.py")
    open(waiter, "w").write(
        "import os, subprocess, sys, time\n"
        f"subprocess.run([sys.executable, {agent!r}, 'crash', {H + '/api/x'!r}])\n"
        "time.sleep(60)\n")
    t0 = _t.time()
    cp = subprocess.run([sys.executable, "-m", "trumanflow", "run", tape, "--mode", "browser", "--quiet", "--", sys.executable, waiter],
                        env=tf_env(), cwd=ROOT, capture_output=True, text=True, timeout=120)
    took = _t.time() - t0
    assert cp.returncode == 3 and took < 45, f"a crashed Chrome was noticed only after the agent ({took:.0f} s), exit {cp.returncode}"
