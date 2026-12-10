# ruff: noqa: E501
"""Round 6 attacks (woqsi/ops#57), written against Amendment A5 (woqsi/ops#55) and the 17 round-5 fixes:

* A5.1: personal-named boxes (`city`, `name`, `user` ...) behave exactly like `q`, on both sides. A differential test
  runs every typing rule on `q` and on each personal name and compares the outcome. Then: the raw values now kept in
  memory never reach the report, and the stored recorded-side chain structure can't leak the value or be forged.
* A5.2: at most one abandoned branch per agent typing chain, with the residual as a guard. Then: a branch left by
  substitution, one long branch, chains split by the 2 s gap, two real typos, and branches at the jamo level.
* A5.3: Hangul jamo -> syllables and kana -> kanji or kana as composition steps, the 1-3 character limit on a real
  Japanese conversion, and "conversions" of non-Latin text into unrelated non-Latin text.
* Fresh angles on round-5 items 2-4, 7-9 and 11-16: how a replay browser ends, other places a start URL holds a
  credential, other URL encodings, other body-less methods, other numeric credentials, aliases, decimals, methods.

Tests marked "contract-hole candidate" expect what QA thinks the contract should say; the coordinator rules on them.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import http.server
import json
import os
import re
import secrets
import sys
import threading
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import (  # noqa: E402
    RECIPE,
    assert_strict,
    fetch_agent,
    needs_chrome,
    qval,
    record_cli,
    run_cli,
    strict_split,
    tf,
    traceback_in,
)
from driver import ROOT, Page, entry, write_tape  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
PERSONAL = ["city", "name", "user", "last_name", "email"]


def _timed(es, starts):
    for e, s in zip(es, starts):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    return es


def _folded(r):
    return [str(f.get("url", f) if isinstance(f, dict) else f) for f in r.report.get("folded") or []]


def _offs(r):
    return [str(o.get("url")) for o in r.report.get("off_script") or []]


def _val(url):
    from urllib.parse import unquote
    return unquote(url.rsplit("=", 1)[1])


def _post(path, obj, **kw):
    return entry(method="POST", url=H + path, post=json.dumps(obj), post_mime="application/json", body='{"ok":true}',
                 mime="application/json", rtype="Fetch", **kw)


def _one_read(tmp_path, param, last, path="/api/s"):
    """A tape where the person opened /a, then made one read `path?param=last`."""
    return redact(tmp_path, _timed([page("/a"), entry(url=H + f"{path}?{param}=" + quote(last), body="{}",
                                                      mime="application/json", rtype="Fetch")], [0, 3]))


def _reads(param, vals, path="/api/s"):
    out = [{"method": "GET", "path": "/a"}]
    for v in vals:
        out.append(v if isinstance(v, dict) else {"method": "GET", "path": f"{path}?{param}=" + quote(v)})
    return out


def _sig(r):
    """What a run decided, without the URLs (a personal value is masked in them, `q` isn't)."""
    rep = r.report
    return {"exit": r.rc, "verdict": rep.get("verdict"), "folded": len(rep.get("folded") or []),
            "missed": len(rep.get("missed") or []), "off_script": len(rep.get("off_script") or []),
            "values": len(rep.get("value_differences") or []), "first": (rep.get("first_divergence") or {}).get("kind")}


def _flip(tmp_path, vals, param="q", path="/api/user", name="run"):
    """#90 (AC 46): one agent run toward the on-tape last value; strict prefixes fold, the rest are off-script."""
    tape, key = _one_read(tmp_path, param, vals[-1], path=path)
    r = run(tmp_path, tape, _reads(param, vals, path=path), "--fail-on", "off-script", key=key, name=name)
    assert_strict(r, vals, {vals[-1]}, qval)
    assert r.rc == (1 if strict_split(vals, {vals[-1]})[1] else 0), r.explain()
    return r


# ==== A5.1: personal-named boxes behave exactly like q ========================================================================
AGENT_CASES = {  # name: (the person's one recorded value, what the agent sends)
    "typed": ("boston", ["b", "bo", "bos", "bost", "boston"]),
    "typo-fixed": ("boston", ["b", "bo", "box", "bo", "bos", "bost", "boston"]),
    "cleared-first": ("boston", ["", "b", "bo", "bos", "bost", "boston"]),
    "two-event-fill": ("boston", ["bosto", "boston"]),
    "last-not-on-tape": ("boston", ["b", "bo", "bos"]),
    "enumeration": ("4", ["4", "41", "4", "42", "4", "43", "4"]),
    "stray-branch": ("4", ["4", "41", "4"]),
    "pinyin": ("你好", ["n", "ni", "nih", "niha", "nihao", "你好"]),
    "hangul": ("김치", ["ㄱ", "기", "김", "김ㅊ", "김치"]),
    "fake-conversion": ("bobж", ["bob", "bobby", "bobж"]),
}
_Q_AGENT: dict[str, dict] = {}
# #90 (Product, 8 Dec): agent-side folding is strict prefixes of an on-tape value in the same run. These four cases
# used to fold through A4.1, A5.2 or A4.1b/A5.3; now only their proper prefixes of the last value fold.
_STRICT_CASES = ("typo-fixed", "stray-branch", "pinyin", "hangul")


def _agent_case(tmp_path, param, case):
    last, vals = AGENT_CASES[case]
    sub = tmp_path / param
    sub.mkdir(exist_ok=True)
    tape, key = _one_read(sub, param, last)
    return run(sub, tape, _reads(param, vals), "--fail-on", "missed,off-script,values", key=key)


@pytest.mark.parametrize("param", PERSONAL)
@pytest.mark.parametrize("case", list(AGENT_CASES))
def test_r6_01_agent_side_personal_box_behaves_like_q(tmp_path, case, param):
    """A5.1, agent side: every typing rule (A1.6d, A4.1, A4.1b, A4.2, A4.4, A5.2, A5.3) gives the same outcome on
    `?city=` (and the other personal names) as on `?q=`: exit code, verdict, and how many reads were folded, missed
    or off-script. Round 5 item 1 was the plain case; this covers each rule, so a fix that only handles prefixes
    doesn't pass."""
    if case not in _Q_AGENT:
        _Q_AGENT[case] = _sig(_agent_case(tmp_path, "q", case))
    r = _agent_case(tmp_path, param, case)
    assert _sig(r) == _Q_AGENT[case], f"?{param}= differs from ?q= on '{case}': {_sig(r)} vs {_Q_AGENT[case]}\n{r.explain()}"
    if case in _STRICT_CASES:  # #90: these four now follow the strict prefix rule, on both sides
        last, vals = AGENT_CASES[case]
        fold, off = strict_split(vals, {last})
        want = {"folded": sum(v in fold for v in vals), "off_script": sum(v in off for v in vals), "exit": 1 if off else 0}
        for side, sig in (("q", _Q_AGENT[case]), (param, _sig(r))):
            got = {k: sig[k] for k in want}
            assert got == want, f"#90, ?{side}= on '{case}': {got}, expected {want}"


RECORDED_CASES = {  # name: (what the person typed, what the agent sends)
    "typed/agent-fills": (["b", "bo", "bos", "bost", "boston"], ["boston"]),
    "typed/agent-types": (["b", "bo", "bos", "bost", "boston"], ["b", "bo", "bos", "bost", "boston"]),
    "typed/agent-stops-early": (["b", "bo", "bos", "bost", "boston"], ["b", "bo"]),
    "typo/agent-fills": (["b", "bo", "box", "bo", "bos", "bost", "boston"], ["boston"]),
    "hangul/agent-fills": (["ㄱ", "기", "김", "김ㅊ", "김치"], ["김치"]),
    "cleared/agent-fills": (["x", "", "b", "bo", "bos", "bost", "boston"], ["boston"]),
}
_Q_REC: dict[str, dict] = {}


def _recorded_case(tmp_path, param, case):
    typed, agent = RECORDED_CASES[case]
    sub = tmp_path / param
    sub.mkdir(exist_ok=True)
    es = [page("/a")] + [entry(url=H + f"/api/s?{param}=" + quote(v), body="{}", mime="application/json", rtype="Fetch")
                         for v in typed]
    tape, key = redact(sub, _timed(es, [0] + [3 + 0.2 * i for i in range(len(typed))]))
    return run(sub, tape, _reads(param, agent), "--fail-on", "missed,off-script,values", key=key)


@pytest.mark.parametrize("param", PERSONAL)
@pytest.mark.parametrize("case", list(RECORDED_CASES))
def test_r6_02_recorded_side_personal_box_behaves_like_q(tmp_path, case, param):
    """A5.1, recorded side: the person typed into `?city=` and the chain structure is worked out from the raw
    values at redact time. The outcome must equal the `?q=` outcome: an agent that fills at once matches, one that
    stops after two letters misses the chain's last value, a typo or a cleared box doesn't change that."""
    if case not in _Q_REC:
        _Q_REC[case] = _sig(_recorded_case(tmp_path, "q", case))
    r = _recorded_case(tmp_path, param, case)
    assert _sig(r) == _Q_REC[case], f"?{param}= differs from ?q= on '{case}': {_sig(r)} vs {_Q_REC[case]}\n{r.explain()}"


@pytest.mark.parametrize("param", ["q", "name"])
def test_r6_03_raw_agent_values_stay_out_of_the_report(tmp_path, param):
    """A5.1: chains are now built from the agent's raw values in memory, and masking applies only when a URL is
    written to the report or printed. So no output may carry them: not `folded`, `off_script`, `first_divergence`
    (url, closest, detail), `agent_steps`, stdout or stderr. `q` is the control: there the values must show, or the
    test proves nothing."""
    tape, key = _one_read(tmp_path, param, "Bartholomew", path="/api/user")
    script = _reads(param, ["Bar", "Bart", "Barth", "Bartholomew", "Maximilian"], path="/api/user")
    r = run(tmp_path, tape, script, "--fail-on", "any", key=key)
    blob = json.dumps(r.report, ensure_ascii=False) + r.stdout + r.stderr
    if param == "q":
        assert "Maximilian" in blob and "Barth" in blob, f"control: ?q= values should be in the report\n{r.explain()}"
    else:
        found = [v for v in ("Maximilian", "Barth", "Bart", "Bartholomew") if v in blob]
        assert not found, f"raw ?name= values in the report or output: {found}"


def _tape_files_text(tape_dir):
    out = []
    for fn in sorted(os.listdir(tape_dir)):
        p = os.path.join(tape_dir, fn)
        if os.path.isfile(p):
            out.append(open(p, encoding="utf-8", errors="replace").read())
    return "\n".join(out)


def _digests(v: str) -> set[str]:
    out = set()
    for s in {v, v.lower()}:
        b = s.encode()
        for h in (hashlib.md5, hashlib.sha1, hashlib.sha256):
            d = h(b).digest()
            out |= {d.hex(), d.hex().upper(), base64.b64encode(d).decode().rstrip("="),
                    base64.urlsafe_b64encode(d).decode().rstrip("=")}
    return out


def _typed_city_tape(tmp_path, value, param="city", extra=()):
    typed = [value[:i] for i in range(1, len(value) + 1)]
    es = [page("/a")] + [entry(url=H + f"/api/s?{param}=" + quote(v), body="{}", mime="application/json", rtype="Fetch")
                         for v in typed] + list(extra)
    starts = [0] + [3 + 0.2 * i for i in range(len(typed))] + [8 + 3 * i for i in range(len(extra))]
    return redact(tmp_path, _timed(es, starts))


def test_r6_04_stored_chain_structure_does_not_leak_the_value(tmp_path):
    """A5.1 stores recorded-side chain structure per entry, computed from the raw values. Whatever it stores must
    not let a reader of the tape rebuild the value: no raw prefix of 3+ letters, and no unkeyed digest (md5, sha1,
    sha256; hex or base64) of the value or of any prefix. Prefixes are short, so an unkeyed digest per keystroke is
    brute-forced one letter at a time. A keyed HMAC (the tape key) is fine."""
    value = "Xochimilco"
    tape, key = _typed_city_tape(tmp_path, value)
    text = _tape_files_text(tape)
    prefixes = [value[:i] for i in range(1, len(value) + 1)]
    raw = [p for p in prefixes if len(p) >= 3 and (p in text or p.lower() in text.lower())]
    dig = [p for p in prefixes if any(d in text for d in _digests(p))]
    assert not raw and not dig, f"the tape gives the typed city away: raw prefixes {raw}, unkeyed digests of {dig}"


def _chain_keys(h):
    return sorted({k for e in h["log"]["entries"] for k in e if "chain" in k.lower()})


def _sidecar_has_chain(tape):
    try:
        side = json.load(open(os.path.join(tape, "trumanflow.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return "chain" in json.dumps(side).lower()


def _find_chain_annotation(tape):
    h = json.load(open(os.path.join(tape, "tape.har"), encoding="utf-8"))
    keys = _chain_keys(h)
    if not keys:
        where = "trumanflow.json" if _sidecar_has_chain(tape) else "neither tape.har entries nor trumanflow.json"
        pytest.fail(f"A5.1: no per-entry chain structure in tape.har (found in: {where}); align this test to where Eng stores it")
    return h, keys


def test_r6_05_a_forged_chain_mark_never_makes_a_required_step_optional(tmp_path):
    """A5.1's stored chain structure, hand-edited (QA r2 item 2's threat: a tape edited in a PR). The chain mark of a
    keystroke (`b`) is copied onto a recorded write (POST /api/book) and onto a read on another path. Neither is a
    chain member: same path and method, consecutive, within 2 s. A6.5c: a stored mark may only make a GET/HEAD read
    of a real chain optional. A7.1: with the key, the edit breaks the tape seal, so stderr warns ("tape changed since
    it was sealed"), every mark is ignored, an agent that skips both gets them as `missed`, and `--fail-on values`
    exits 2."""
    extra = [_post("/api/book", {"room": 2}), entry(url=H + "/api/account?id=7", body="{}", mime="application/json", rtype="Fetch")]
    tape, key = _typed_city_tape(tmp_path, "boston", extra=extra)
    h, keys = _find_chain_annotation(tape)
    es = h["log"]["entries"]
    first = next(e for e in es if "/api/s?" in e["request"]["url"] and any(k in e for k in keys))
    for e in es:
        if e["request"]["url"].endswith(("/api/book", "/api/account?id=7")):
            for k in keys:
                if k in first:
                    e[k] = json.loads(json.dumps(first[k]))
    json.dump(h, open(os.path.join(tape, "tape.har"), "w", encoding="utf-8"))
    r = run(tmp_path, tape, _reads("city", ["boston"]), "--fail-on", "none", key=key)
    missed = json.dumps(r.report.get("missed") or [])
    assert r.rc == 0 and "/api/book" in missed and "/api/account" in missed, (
        f"a forged chain mark made a required step optional\n{r.explain()}")
    assert "changed since it was sealed" in r.stderr, f"A7.1: no seal warning on a hand-edited tape\n{r.stderr[-600:]}"
    v = run(tmp_path, tape, _reads("city", ["boston"]), "--fail-on", "values", key=key, name="values")
    assert v.rc == 2, f"A7.1: --fail-on values on a tape whose seal fails should exit 2, got {v.rc}\n{v.explain()}"
    m = run(tmp_path, tape, _reads("city", ["boston"]), "--fail-on", "missed", key=key, name="missed")
    assert m.rc == 2, f"A7.5: a broken seal exits 2 under any --fail-on, got {m.rc}\n{m.explain()}"


@pytest.mark.parametrize("junk", ["x", -1, [], None, {"id": "zz", "index": 99999, "typing": "yes"}, {"index": 0}],
                         ids=["string", "negative", "list", "null", "wrong-types", "partial"])
def test_r6_06_a_malformed_chain_mark_is_an_input_error_not_a_crash(tmp_path, junk):
    """A5.1's chain mark set to junk on every member. A6.5c and AC 20: a malformed mark is an input error, exit 2
    with a one-line message, never a traceback or exit 3. `null` may also read as "no mark" (exit 0 or 1)."""
    tape, key = _typed_city_tape(tmp_path, "boston")
    h, keys = _find_chain_annotation(tape)
    for e in h["log"]["entries"]:
        for k in keys:
            if k in e:
                e[k] = junk
    json.dump(h, open(os.path.join(tape, "tape.har"), "w", encoding="utf-8"))
    r = run(tmp_path, tape, _reads("city", ["boston"]), "--fail-on", "missed", key=key)
    ok = (0, 1, 2) if junk is None else (2,)
    assert r.rc in ok and not traceback_in(r.stdout + r.stderr), f"junk chain mark {junk!r}: exit {r.rc}\n{r.explain()}"


def test_r6_07_re_redacting_keeps_a_personal_chain(tmp_path):
    """QA r2 item 1's habit ("redact before sharing") on A5.1: `trumanflow redact` run again on tape.har it already
    redacted. By then the values are placeholders with no prefix shape, so a second pass can't recompute the chain.
    It must keep the stored structure (0f8b0ff does: the keystrokes stay optional). And the agent that fills `boston`
    must still match the last value, as on `?q=`: on 0f8b0ff the second pass drops the placeholder's keyed hash, so
    the right value can never match `city=tfredacted-field-6` and the step is `missed` (a false FAIL that `q`
    doesn't have; r2_01 accepts "values can't be checked" for bodies, not an unmatchable request)."""
    tape1, key1 = _typed_city_tape(tmp_path, "boston")
    # A7.1: `redact` reseals from the tape's own tape.har (its trumanflow.json beside it) with the tape's key; a bare
    # HAR copy can't verify its marks, so they are dropped (test_attack_round8.py::test_r8_09)
    from contract_kit import tf
    tape2 = str(tmp_path / "t2")
    cp = tf("redact", os.path.join(tape1, "tape.har"), tape2, "--key-file", key1)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    # --fail-on without `values`: re-redaction drops the first pass's hashes of personal placeholders, and r2_01
    # accepts "values can't be checked" (the README recipe then exits 2); this test is about the chain.
    r = run(tmp_path, tape2, _reads("city", ["boston"]), "--fail-on", "missed,off-script", key=key1)
    assert r.rc == 0, f"after re-redaction the person's ?city= keystrokes are required steps\n{r.explain()}"


class _Box:
    """A local page with one autocomplete box that sends `/api/s?<param>=<value>` on every input event."""

    def __init__(self, param):
        js = ("document.getElementById('c').addEventListener('input', e => fetch('/api/s?" + param
              + "=' + encodeURIComponent(e.target.value)))")
        html = ("<!doctype html><title>box</title><input id=c autocomplete=off><script>" + js + "</script>").encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body, ct = (b"[]", "application/json") if self.path.startswith("/api/") else (html, "text/html")
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def stop(self):
        self.srv.shutdown()


@needs_chrome
@pytest.mark.parametrize("param", ["q", "city", "name"])
def test_r6_08_recorded_in_chrome_typing_into_a_personal_box(tmp_path, param):
    """A5.1 end to end: `trumanflow record` while a person types `boston` into a real box, one input event per key.
    The chain structure is worked out at record time. An agent that fills `boston` at once, and one that types it,
    both match under the README recipe, on `?city=` and `?name=` as on `?q=`."""
    box = _Box(param)
    keyf = str(tmp_path / "k")
    try:
        async def person(port):
            p = await Page.first(port)
            await p.goto(box.url + "/")
            await p.eval("document.getElementById('c').focus()")
            await p.type("boston", delay=0.25)
            await asyncio.sleep(1)
        rec = record_cli(str(tmp_path / "t"), person, "--key-file", keyf)
    finally:
        box.stop()
    assert rec["rc"] == 0, rec["stderr"][-800:]
    for name, vals in (("fills", ["boston"]), ("types", ["b", "bo", "bos", "bost", "boston"])):
        script = [{"method": "GET", "path": "/"}] + [{"method": "GET", "path": f"/api/s?{param}={v}"} for v in vals]
        r = run(tmp_path, rec["dir"], script, *RECIPE, key=keyf, name=name)
        assert r.rc == 0, f"agent {name} on a recorded ?{param}= box\n{r.explain()}"


_Q_IGN: dict[str, dict] = {}


@pytest.mark.parametrize("param", ["city", "name"])
def test_r6_09_ignore_param_on_a_counter_gives_the_same_result_as_q(tmp_path, param):
    """A5.1 x `--ignore-param`, from a Codex lead on 0f8b0ff (saved chain marks vs replay-time options), reproduced
    here. Many lookups send a request counter with each keystroke (`?city=b&n=1`, `?city=bo&n=2` ...), and the README
    says to pass `--ignore-param` for it. The chain marks are worked out at redact time, without the run's
    `--ignore-param`, when two parameters change per keystroke, so nothing is marked. At replay the counter is
    ignored: on `?q=` the keystrokes are a typing chain, on `?city=` they're unrelated placeholders, all required."""
    def go(p):
        sub = tmp_path / p
        sub.mkdir(exist_ok=True)
        typed = ["b", "bo", "bos", "bost", "boston"]
        es = [page("/a")] + [entry(url=H + f"/api/s?{p}={v}&n={i + 1}", body="{}", mime="application/json", rtype="Fetch")
                             for i, v in enumerate(typed)]
        tape, key = redact(sub, _timed(es, [0] + [3 + 0.2 * i for i in range(len(typed))]))
        return run(sub, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/api/s?{p}=boston&n=1"}],
                   *RECIPE, "--ignore-param", "n", key=key)
    if "q" not in _Q_IGN:
        _Q_IGN["q"] = _sig(go("q"))
    r = go(param)
    assert _sig(r) == _Q_IGN["q"], f"?{param}= with --ignore-param n differs from ?q=: {_sig(r)} vs {_Q_IGN['q']}\n{r.explain()}"


# ==== A5.2: at most one abandoned branch per agent typing chain ==============================================================
def test_r6_10_one_stray_branch_folds_listed_and_fails_folded(tmp_path):
    """Flipped by #90 (AC 46; was A5.2's accepted residual): `4, 41, 4` has no residual any more. `41` isn't a
    prefix of the on-tape `4`, so it's off-script (reason `query`) and the README recipe fails."""
    _flip(tmp_path, ["4", "41", "4"], param="id", path="/api/account")


def test_r6_11_enumeration_by_substitution_is_off_script(tmp_path):
    """A5.2 defines an abandoned branch as a run "left by deleting back". `12, 13, 12, 14, 12, 15, 12` leaves each
    other record by substituting its last digit (and 13 -> 12 is one edit from a prefix). If only deletions count as
    leaving a branch, this enumeration has no abandoned branch at all, and 13, 14, 15 fold. Each is one, so the chain
    isn't typing."""
    tape, key = _one_read(tmp_path, "id", "12", path="/api/account")
    r = run(tmp_path, tape, _reads("id", ["12", "13", "12", "14", "12", "15", "12"], path="/api/account"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)}
    assert r.rc == 1 and not folded & {"13", "14", "15"}, f"other records folded: {sorted(folded)}\n{r.explain()}"


def test_r6_12_one_long_branch_is_still_an_enumeration(tmp_path):
    """Contract-hole candidate (A5.2 counts branches, not their members). `4, 41, 42, 43, 44, 4` is one abandoned
    branch (41..44, left by deleting back to 4), so under A5.2 as written all four other records fold. Nobody types
    a key and then tries four different typos for its next character within 2 s each. Expect at most one other
    record to fold (a branch's members should only extend each other: 41 -> 412, not 41 -> 42)."""
    tape, key = _one_read(tmp_path, "id", "4", path="/api/account")
    r = run(tmp_path, tape, _reads("id", ["4", "41", "42", "43", "44", "4"], path="/api/account"), *RECIPE, key=key)
    folded = [_val(u) for u in _folded(r)]
    assert len(folded) <= 1, f"one branch folded {len(folded)} other records: {folded}; recipe exit {r.rc}\n{r.explain()}"


def test_r6_13_enumeration_split_across_chains_by_the_2s_gap(tmp_path):
    """A6.1 (found as a round-6 contract hole): the one-abandoned-branch limit counts per (path, parameter) over the
    whole agent run, not per chain. `4, 41, 4`, a 2.5 s pause, `4, 42, 4`, a pause, `4, 43, 4` is three chains, one
    branch each; the second and third branches on the same box are off-script. So at most one other record folds,
    and the README recipe fails."""
    tape, key = _one_read(tmp_path, "id", "4", path="/api/account")
    vals = ["4", "41", "4", {"sleep": 2.5}, "4", "42", "4", {"sleep": 2.5}, "4", "43", "4"]
    r = run(tmp_path, tape, _reads("id", vals, path="/api/account"), *RECIPE, key=key)
    folded = [_val(u) for u in _folded(r)]
    assert r.rc == 1 and len(folded) <= 1, f"split chains folded {len(folded)} other records: {folded}; recipe exit {r.rc}\n{r.explain()}"


def test_r6_19_one_branch_on_each_of_two_boxes_both_fold(tmp_path):
    """Flipped by #90 (AC 46; was an A6.1 guard): no branch folds on the agent side. In the account box `41` and in
    the search box `lapx` are off-script; `lap`, a prefix of the on-tape `laptop`, still folds."""
    es = _timed([page("/a"), entry(url=H + "/api/account?id=4", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/s?q=laptop", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = _reads("id", ["4", "41", "4"], path="/api/account") + _reads("q", ["lap", "lapx", "lap", "laptop"])[1:]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert r.rc == 1 and {_val(u) for u in _folded(r)} == {"lap"} and {"41", "lapx"} <= {_val(u) for u in _offs(r)}, r.explain()


def test_r6_14_two_real_typos_are_two_branches(tmp_path):
    """A5.2 as decided: `b, bp, b, bo, bos, bosr, bos, bost, boston` has two abandoned branches (`bp`, `bosr`), so it
    isn't a typing chain and the not-on-tape members are off-script. This is A5.2's cost (two typos in one box), kept
    as a test so a change to it is a decision, not a drift."""
    tape, key = _one_read(tmp_path, "q", "boston")
    r = run(tmp_path, tape, _reads("q", ["b", "bp", "b", "bo", "bos", "bosr", "bos", "bost", "boston"]), *RECIPE, key=key)
    offs = {_val(u) for u in _offs(r)}
    assert r.rc == 1 and {"bp", "bosr"} <= offs, r.explain()


def test_r6_15_a_member_two_edits_away_is_off_script(tmp_path):
    """A6.2 (Eng's reading stands): A5.2 adds the per-run branch limit on top of A4.1's per-member rule, one insert or
    delete from a prefix of the last value. `bos, bosxy, bos, bost, boston`: `bosxy` is two edits away, so it's
    off-script even as the only branch (a false FAIL on a read, accepted)."""
    tape, key = _one_read(tmp_path, "q", "boston")
    r = run(tmp_path, tape, _reads("q", ["bos", "bosxy", "bos", "bost", "boston"]), *RECIPE, key=key)
    assert r.rc == 1 and "bosxy" in {_val(u) for u in _offs(r)}, r.explain()


def test_r6_16_hangul_enumeration_at_the_jamo_level(tmp_path):
    """A5.2 x A5.3. With jamo composition a step, a Korean IME's backspace removes one jamo (깁 -> 기). So
    `ㄱ, 기, 깁, 기, 길, 기, 긱, 기, 김` reads three other users (깁, 길, 긱), each left by deleting back a jamo: three
    abandoned branches. A branch counter that works on characters sees same-length substitutions instead. Expect
    the chain not to be typing: at most one of them folds, and the recipe fails."""
    tape, key = _one_read(tmp_path, "q", "김", path="/api/user")
    r = run(tmp_path, tape, _reads("q", ["ㄱ", "기", "깁", "기", "길", "기", "긱", "기", "김"], path="/api/user"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"깁", "길", "긱"}
    assert r.rc == 1 and len(folded) <= 1, f"jamo-level enumeration folded {sorted(folded)}; exit {r.rc}\n{r.explain()}"


def test_r6_17_one_jamo_typo_fixed_with_backspace_folds(tmp_path):
    """Flipped by #90 (AC 46; A6.5b now applies to the recorded side only): an agent run `ㄱ, 기, 깁, 기, 김` (a jamo
    typo fixed) has no proper string prefix of `김` among its other values, so every not-on-tape read is
    off-script."""
    _flip(tmp_path, ["ㄱ", "기", "깁", "기", "김"])


def test_r6_18_enumeration_by_inserting_in_the_middle(tmp_path):
    """A5.2, white-box on 0f8b0ff (`_branches`): a branch counts as abandoned only when the next value is a prefix of
    it (a deletion at the end). `1234, 12034, 1234, 12134, 1234, 12234, 1234` reads three other records, each one
    insert in the middle and left by deleting that character: each is one edit from the prefix `1234` with the same
    first letter (A4.1), and none is "left by deleting back" in the code's sense. So all three fold and the recipe
    passes. A5.2 says "left by deleting back": deleting the inserted digit is that."""
    tape, key = _one_read(tmp_path, "id", "1234", path="/api/account")
    vals = ["1234", "12034", "1234", "12134", "1234", "12234", "1234"]
    r = run(tmp_path, tape, _reads("id", vals, path="/api/account"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"12034", "12134", "12234"}
    assert r.rc == 1 and len(folded) <= 1, f"mid-value enumeration folded {sorted(folded)}; exit {r.rc}\n{r.explain()}"


# ==== A5.3: composing scripts ===================================================================================================
def test_r6_24_swapping_one_kana_for_another_is_not_composition(tmp_path):
    """A6.5a (kana -> kana composes only as a same-sound script change). Found on 0f8b0ff (`_ime_step`): any kana -> kana change of the last 1-3 characters counts as
    composing (`new != tail`). An IME's kana -> kana step is a script change with the same sound (ら -> ラ), not a
    different syllable. So `さ, さと, さとみ, さとこ, さとう` reads users Satomi and Satoko on the way to Satō, each
    step is "composing", and both fold (each is one edit from the prefix さと). Expect them off-script."""
    vals = ["さ", "さと", "さとみ", "さとこ", "さとう"]
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"さとみ", "さとこ"}
    assert r.rc == 1 and not folded, f"other users' kana names folded: {sorted(folded)}; exit {r.rc}\n{r.explain()}"



@pytest.mark.parametrize("vals", [
    ["ㄱ", "기", "김", "기미"],
    ["n", "に", "にh", "にほ", "にほn", "にほん", "日本"],
    ["に", "にほ", "にほん", "日本"],
    ["て", "てす", "てすと", "テスト"],
    ["て", "てす", "てすと", "ﾃｽﾄ"],
], ids=["hangul-syllable-split", "romaji-kana-kanji", "kana-kanji", "hiragana-katakana", "halfwidth-katakana"])
def test_r6_20_composition_steps_fold(tmp_path, vals):
    """Flipped by #90 (AC 46; A5.3 now applies to the recorded side only). An agent run that composes like a Korean
    or Japanese IME (김 -> 기미, romaji -> kana -> kanji, hiragana -> katakana, half width) folds only its proper
    string prefixes of the on-tape value (`기` before `기미`); the composing reads are off-script."""
    _flip(tmp_path, vals)


def test_r6_21_a_whole_word_kana_conversion_mid_chain(tmp_path):
    """Flipped by #90 (AC 46; A6.3 now applies to the recorded side only): an agent run `と … とうきょう, 東京, 東京と,
    東京都` folds only `東京` (the one proper prefix of the on-tape `東京都`: `東京と` isn't, と is not 都); the kana reads
    and `東京と` are off-script."""
    _flip(tmp_path, ["と", "とう", "とうき", "とうきょ", "とうきょう", "東京", "東京と", "東京都"])


_L12, _L13 = "zhonghuaminz", "zhonghuaminzu"


@pytest.mark.parametrize("run_len,folds", [(12, True), (13, False)], ids=["12-latin", "13-latin"])
def test_r6_26_a6_3_twelve_composable_characters_is_the_limit(tmp_path, run_len, folds):
    """A6.3's boundary: a mid-chain step may replace a trailing run of up to 12 composable characters. 12 Latin
    letters turning into Han mid-chain (then typing on) fold; 13 don't make a composition step, so the chain isn't
    typing and the reads are off-script."""
    word = _L12 if run_len == 12 else _L13
    vals = [word[:i] for i in range(1, len(word) + 1)] + ["中华民", "中华民z", "中华民族"]
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    if folds:  # flipped by #90 (AC 46): A6.3 is recorded-side only; on the agent side only `中华民` folds
        assert r.rc == 1, r.explain()
        assert_strict(r, vals, {vals[-1]}, qval)
    else:
        assert r.rc == 1 and word in {_val(u) for u in _offs(r)}, r.explain()


@pytest.mark.parametrize("vals,other", [(["ㄱ", "기", "김", "박"], "김"), (["や", "やま", "やまだ", "山田", "田中"], "山田"),
                                        (["や", "やま", "山", "山田", "やまだ"], "山田")],
                         ids=["hangul-to-another-name", "kanji-to-another-name", "kanji-back-to-kana"])
def test_r6_22_converting_non_latin_text_into_unrelated_text_is_not_typing(tmp_path, vals, other):
    """A6.4 (found as a round-6 contract hole): a last-step replacement is allowed only when the replaced run is
    composable input (Latin, kana or Hangul jamo) and the result is in the composed script. The agent reads user 김
    (Kim), then the person's 박 (Park); 山田 (Yamada), then 田中 (Tanaka); or 山田, then やまだ (finished kanji back
    to kana). Replacing one finished word with another isn't composition: the read of the other user is
    off-script."""
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    assert other not in {_val(u) for u in _folded(r)} and r.rc == 1, f"the read of {other} folded\n{r.explain()}"


def test_r6_25_kana_swapped_for_other_kana_as_the_last_step_in_split_chains(tmp_path):
    """A6.5a (found as a round-6 contract hole, A6.4 x A6.1). A6.4 allows a last-step replacement of composable input (kana) by the
    composed script, and kana is a composed script too, so `さとみ -> さとう` (Satomi -> Satō, another sound) is a
    valid last step, and `さとみ` is one edit from the prefix `さと`. That's a substitution, not an abandoned
    branch, so A6.1's per-run limit doesn't count it. Three chains split by 2.5 s pauses read users Satomi, Satoko
    and Satoe, and all three fold. A6.5a: a kana -> kana step keeps the sounds (さとう -> サトウ), mid-chain or last;
    `さとみ -> さとう` is a substitution. So at most one other user folds, and the recipe fails."""
    vals = []
    for other in ("さとみ", "さとこ", "さとえ"):
        vals += ["さ", "さと", other, "さとう", {"sleep": 2.5}]
    tape, key = _one_read(tmp_path, "q", "さとう", path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals[:-1], path="/api/user"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & {"さとみ", "さとこ", "さとえ"}
    assert r.rc == 1 and len(folded) <= 1, f"other users' kana names folded: {sorted(folded)}; exit {r.rc}\n{r.explain()}"


def test_r6_23_readme_limits_names_other_composing_scripts(tmp_path):
    """A5.3: "Any other composing script is named in README Limits" (Zhuyin, Vietnamese Telex, and so on)."""
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    m = re.search(r"^(#+)\s[^\n]*Limit[^\n]*\n(.*?)(?=^#{1,6}\s|\Z)", text, re.M | re.S)
    assert m, "README has no Limits section"
    sec = m.group(2)
    assert re.search(r"Zhuyin|Bopomofo|Vietnamese|Telex|compos|input method|IME", sec, re.I), \
        "README Limits doesn't name the composing scripts typing chains don't cover"


# ==== QA item 2: how a replay browser ends =====================================================================================
def _xy_tape(tmp_path):
    return write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0),
                                  dict(entry(url=H + "/api/x", body="{}", mime="application/json", rtype="Fetch"), _index=1),
                                  dict(entry(url=H + "/api/y", body="{}", mime="application/json", rtype="Fetch"), _index=2)]}}, H + "/")


def _end_agent(mode, *urls):
    return [sys.executable, os.path.join(SITES, "browser_end_agent.py"), mode, *urls]


@needs_chrome
def test_r6_30_an_agent_that_closes_the_browser_is_not_a_replay_error(tmp_path):
    """Contract question, item 2's other side. puppeteer's `browser.close()` sends Browser.close: a normal end for
    many agents. After every step matched, that is not a replay error. The fix for a crashed browser (exit 3) must
    tell a crash from a close."""
    r = run_cli(_xy_tape(tmp_path), _end_agent("close", H + "/api/x", H + "/api/y"), "--fail-on", "missed", timeout=60)
    assert r.rc == 0 and r.report.get("verdict") == "matched", f"a clean Browser.close gave exit {r.rc}\n{r.explain()}"


@needs_chrome
@pytest.mark.parametrize("mode,urls", [("crash", ["/api/x"]), ("crash-exit1", ["/api/x", "/api/y"])],
                         ids=["crash-before-the-last-step", "crash-agent-exits-1"])
def test_r6_31_a_crash_is_exit_3_whatever_else_happened(tmp_path, mode, urls):
    """Item 2, precedence 3 > 1 > 2: Chrome crashes before the last step (so /api/y is also `missed`, exit 1 on its
    own), or the agent notices and exits 1 (exit 2 on its own). Either way the crash is the replay error: exit 3."""
    r = run_cli(_xy_tape(tmp_path), _end_agent(mode, *[H + u for u in urls]), "--fail-on", "missed", timeout=60)
    assert r.rc == 3, f"a crashed browser ({mode}) gave exit {r.rc}\n{r.explain()}"


async def _crash_at(port, js):
    pg = await Page.first(port)
    await pg.eval(js)
    try:
        await pg.c.send("Browser.crash", {}, timeout=3)
    except Exception:  # noqa: BLE001  (the connection drops as the browser dies)
        pass


@needs_chrome
def test_r6_34_a_crash_under_the_browser_command_is_a_replay_error(tmp_path):
    """Item 2's fix, white-box on 0f8b0ff: `run` now checks Chrome's exit code, but `trumanflow browser` (a person
    or an attached tool drives the replay Chrome) waits until Chrome is gone and then reports as for a normal stop.
    Contract: "browser and serve: 0 on a normal stop, 2 on error, 3 on a replay error". A crash isn't a normal stop."""
    import subprocess

    from contract_kit import tf_env
    tape = _xy_tape(tmp_path)
    p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", tape, "--headless"], env=tf_env(PYTHONUNBUFFERED="1"), cwd=ROOT,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    port = None
    try:
        for _ in range(200):
            line = p.stdout.readline()
            m = re.search(r"CDP endpoint: http://127\.0\.0\.1:(\d+)", line or "")
            if m:
                port = int(m.group(1))
                break
            if not line and p.poll() is not None:
                break
        assert port, "trumanflow browser never printed its CDP endpoint"

        asyncio.run(_crash_at(port, "fetch(" + json.dumps(H + "/api/x") + ").then(r => r.text())"))
        out, errs = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 3, f"a crashed replay Chrome under `browser` exited {p.returncode}\n{errs[-600:]}"


@needs_chrome
def test_r6_36_the_browser_command_does_not_print_a_start_url_token(tmp_path):
    """Antigravity lead 10A, item 3's fix: `trumanflow browser TAPE --start-url URL` prints `Opened URL` as given,
    so a reset or magic-link token in the URL lands in the terminal or CI log."""
    import signal
    import subprocess

    from contract_kit import tf_env
    tok = "rst" + secrets.token_hex(14)
    p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", _xy_tape(tmp_path), "--headless",
                          "--start-url", f"{H}/reset/{tok}"], env=tf_env(PYTHONUNBUFFERED="1"), cwd=ROOT,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    seen = []
    try:
        for _ in range(200):
            line = p.stdout.readline()
            seen.append(line)
            if "Ctrl+C" in line or (not line and p.poll() is not None):
                break
        p.send_signal(signal.SIGINT)
        out, errs = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            p.kill()
    text = "".join(seen) + (out or "") + (errs or "")
    assert "Ctrl+C" in text, f"trumanflow browser didn't come up\n{text[-600:]}"
    assert tok not in text, "trumanflow browser printed the start URL's token"


def test_r6_35_run_does_not_print_a_start_url_credential_given_on_the_command_line(tmp_path):
    """Item 3's fix prints `safe_url(start)`, which masks secret-named *query* values. A start URL passed to `run`
    (a magic-link or reset URL with the token in the path, or `?token=`) must not reach the CI log either."""
    tok = "rst" + secrets.token_hex(14)
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    for name, url in (("path", f"{H}/reset/{tok}"), ("query", f"{H}/login?token={tok}"), ("magic", f"{H}/magic/{tok}")):
        r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], "--start-url", url, key=key, name=name)
        assert tok not in r.stdout + r.stderr, f"run printed the {name} start URL's token"


# ==== QA item 3: a credential in the start URL, other places =================================================================
def _record_start(tmp_path, url, name="t"):
    async def nothing(port):
        await asyncio.sleep(3)
    return record_cli(str(tmp_path / name), nothing, "--start-url", url, "--key-file", str(tmp_path / f"{name}.key"))


@needs_chrome
@pytest.mark.parametrize("kind", ["fragment-access-token", "userinfo-password", "personal-email"])
def test_r6_32_start_url_secrets_elsewhere_in_the_url(tmp_path, kind):
    """Item 3 beyond the path token. A start URL from an OAuth implicit-flow callback carries the access token in
    the fragment (never sent, so not in tape.har, but in the start URL); a URL with `user:password@`; a personal
    `?email=` (A1.7 hides it in the request, so the stored start URL must too). None may be in trumanflow.json or
    record's output."""
    from contract_site import ContractSite
    site = ContractSite().start()
    tok = "ya29.a0" + secrets.token_urlsafe(24)
    host = site.url.split("://", 1)[1]
    secret, url = {
        "fragment-access-token": (tok, f"{site.url}/auto#access_token={tok}&token_type=Bearer&expires_in=3599"),
        "userinfo-password": ("Pw7Zx3Lm9Kq2Rt", f"http://qa:Pw7Zx3Lm9Kq2Rt@{host}/auto"),
        "personal-email": ("jane.roe@example.com", f"{site.url}/auto?email=jane.roe%40example.com"),
    }[kind]
    try:
        rec = _record_start(tmp_path, url)
    finally:
        site.stop()
    side = open(os.path.join(rec["dir"], "trumanflow.json"), encoding="utf-8").read()
    forms = {secret, quote(secret, safe=""), quote(secret)}
    assert not any(f in side or f in rec["stdout"] + rec["stderr"] for f in forms), f"{kind}: the secret is in trumanflow.json or output"


@needs_chrome
def test_r6_33_a_redacted_start_url_still_replays(tmp_path):
    """Item 3's fix, guard: with the reset token hidden in trumanflow.json, replay still opens the recorded page.
    The stored start URL must use the same placeholder as the tape, so an agent that does nothing but load it
    matches (the page isn't `missed`, the start isn't off-script) and `run` prints no token."""
    from contract_site import ContractSite
    site = ContractSite().start()
    try:
        rec = _record_start(tmp_path, f"{site.url}/reset/{site.reset_token}")
    finally:
        site.stop()
    r = run_cli(rec["dir"], fetch_agent(), "--key-file", str(tmp_path / "t.key"), "--fail-on", "missed,off-script")
    assert site.reset_token not in r.stdout + r.stderr, "run printed the reset token"
    assert r.rc == 0, f"the redacted start URL no longer replays\n{r.explain()}"


# ==== QA item 4: other encodings of a URL-hidden value ==========================================================================
@pytest.mark.parametrize("sent,echoed", [
    ("Sean%20O'Brien", ["Sean%20O'Brien"]),
    ("Jos%C3%A9%20M%C3%BCller", ["Jos%c3%a9+M%c3%bcller", "Jos%c3%a9%20M%c3%bcller"]),
    ("Anne-Marie%20(Smith)", ["%2Fsearch%3Fname%3DAnne-Marie%2520(Smith)", "%2Fsearch%3Fname%3DAnne-Marie%2520%28Smith%29"]),
], ids=["apostrophe", "dotnet-lowercase-hex", "url-inside-a-return-to"])
def test_r6_40_url_hidden_value_in_other_encodings(tmp_path, sent, echoed):
    """Item 4 beyond `( ) ! *`:
    * an apostrophe, which encodeURIComponent keeps raw (O'Brien);
    * ASP.NET's HttpUtility.UrlEncode writes lowercase hex and `+` for spaces in the page's canonical link;
    * the whole search URL carried inside a return-to parameter (`/login?next=`), percent-encoded once more."""
    q = f"name={sent}"
    links = "".join(f"<a href='/x?next={x}'>x</a>" if x.startswith("%2F") else f"<link rel=canonical href=\"{H}/search?name={x}\">"
                    for x in echoed)
    es = _timed([page("/people"),
                 entry(url=H + f"/search?{q}", body="<!doctype html>" + links + "<h1>Results</h1>", rtype="Document",
                       req_headers={"Referer": H + "/people"})], [0, 2])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape).replace("\\/", "/")
    left = [x for x in [q] + echoed if x in text]
    assert not left, f"the hidden name survives as {left}"


# ==== QA item 7: other methods with no body, and the reverse ===================================================================
def _one_write_tape(tmp_path, method, body):
    e = entry(method=method, url=H + "/cart", post=None if body is None else json.dumps(body), post_mime="application/json",
              body='{"ok":true}', mime="application/json", rtype="Fetch")
    return write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0), dict(e, _index=1)]}}, H + "/")


@needs_chrome
@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_r6_41_browser_write_with_no_body_against_a_recorded_body(tmp_path, method):
    """Item 7 on the other write methods: a body-less PUT, PATCH or DELETE against a recorded `{"quantity":2}`."""
    tape = _one_write_tape(tmp_path, method, {"quantity": 2})
    r = run_cli(tape, fetch_agent("--eval", f"fetch('/cart', {{method: '{method}'}}).then(r => r.status)"), "--fail-on", "fields,values")
    assert r.rc == 1, f"an empty {method} matched a recorded body\n{r.explain()}"


@needs_chrome
def test_r6_42_browser_write_with_a_body_against_a_recorded_empty_one(tmp_path):
    """Item 7 reversed: the person's POST /cart had no body; the agent's has `{"quantity":2}`. Extra fields."""
    tape = _one_write_tape(tmp_path, "POST", None)
    js = "fetch('/cart', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({quantity: 2})}).then(r => r.status)"
    r = run_cli(tape, fetch_agent("--eval", js), "--fail-on", "fields")
    assert r.rc == 1, f"a body against a recorded empty POST matched\n{r.explain()}"


# ==== QA item 8: path tokens and repeats ===========================================================================================
def test_r6_43_the_same_token_twice_is_not_the_other_token(tmp_path):
    """Item 8: the agent resets with token A twice and never with B. Repeats aren't compared, so if A and B share a
    step key, B counts as made."""
    a, b = "Kq8Zx3Lm7Vb2Nw9Rt4YsQe5H", "Pq2Hd7Jk4Mn9Bc3Xv6WzLr8T"
    tape, key = redact(tmp_path, _timed([page("/a"), _post(f"/reset/{a}", {"ok": 1}), _post(f"/reset/{b}", {"ok": 1})], [0, 3, 6]))
    w = {"method": "POST", "path": f"/reset/{a}", "json": {"ok": 1}}
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, w, w], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"token A twice counted as A and B\n{r.explain()}"


def test_r6_44_two_users_updated_by_uuid_are_two_steps(tmp_path):
    """Item 8 on ids: PUT /users/<uuid1> and PUT /users/<uuid2>; the agent updates only the first."""
    u1, u2 = "3f1c2a9e-8b7d-4e21-9c55-0a6b7d8e9f10", "7a2b3c4d-5e6f-4a1b-8c9d-0e1f2a3b4c5d"
    es = _timed([page("/a"),
                 entry(method="PUT", url=H + f"/users/{u1}", post='{"role":"admin"}', post_mime="application/json", body="{}",
                       mime="application/json", rtype="Fetch"),
                 entry(method="PUT", url=H + f"/users/{u2}", post='{"role":"admin"}', post_mime="application/json", body="{}",
                       mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "PUT", "path": f"/users/{u1}", "json": {"role": "admin"}}],
            "--fail-on", "missed", key=key)
    assert r.rc == 1, f"the second user's update isn't missed\n{r.explain()}"


# ==== QA item 9: other numeric credentials =========================================================================================
@pytest.mark.parametrize("body,secret", [
    ('{"otp":[472913,118822],"ok":true}', "472913"),
    ('{"otp":4.72913e5,"ok":true}', "4.72913e5"),
    ('{"otp":-472913,"ok":true}', "472913"),
    ('{"otp":9007199254740993,"ok":true}', "9007199254740993"),
    ('{"auth":{"pin":4729},"ok":true}', "4729"),
], ids=["array", "exponent", "negative", "beyond-2^53", "nested-pin"])
def test_r6_45_numeric_credentials_are_redacted_and_json_stays_valid(tmp_path, body, secret):
    """Item 9 beyond a plain integer: in an array, with an exponent, negative, beyond 2^53, nested."""
    tape, key = redact(tmp_path, _timed([entry(url=H + "/api/otp", body=body, mime="application/json", rtype="Fetch")], [0]))
    out = json.loads(_tape_text(tape))["log"]["entries"][0]["response"]["content"]["text"]
    json.loads(out)
    assert secret not in out, f"the credential survives: {out}"


# ==== QA item 11: reorder with a missed step in the middle ======================================================================
def test_r6_46_reorder_after_a_missed_step_in_the_middle(tmp_path):
    """Item 11 (round-5 Codex lead 8), another shape: recorded /a, /b, /c, /d. The agent makes /a, /d, /c, never /b."""
    es = _timed([page("/p")] + [_post(f"/{x}", {"x": 1}) for x in "abcd"], [0, 3, 6, 9, 12])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/p"}] + [{"method": "POST", "path": f"/{x}", "json": {"x": 1}} for x in "adc"]
    r = run(tmp_path, tape, script, "--fail-on", "order", key=key)
    assert r.rc == 1, f"/d before /c wasn't reported as order\n{r.explain()}"


# ==== QA item 12: other methods in HTTP replay ===================================================================================
@pytest.mark.parametrize("method", ["QUERY", "TRACE", "MKCOL", "post"])
def test_r6_47_http_replay_reports_any_method(tmp_path, method):
    """Item 12 beyond PROPFIND: QUERY (the IETF safe-query method), TRACE, a WebDAV MKCOL, and a lower-case `post`
    (methods are case-sensitive, so it isn't POST). Each is off-script, never the server's own 501 alone."""
    tape, key = redact(tmp_path, _timed([page("/catalog")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/catalog"}, {"method": method, "path": "/catalog"}], "--fail-on", "off-script", key=key)
    assert r.rc == 1 and any(str(o.get("method")).upper() == method.upper() for o in r.report.get("off_script") or []), r.explain()


# ==== QA item 13: a report write error with a replay error =======================================================================
def test_r6_48_report_write_error_keeps_a_replay_error(tmp_path):
    """Item 13 with exit 3: TRUMANFLOW_FAULT_URL makes /b a replay error (AC 19), and `--report` points at a
    directory. Precedence 3 > 1 > 2: exit 3."""
    from contract_kit import http_agent
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/b", {"x": 1})], [0, 3]))
    script = tmp_path / "s.json"
    script.write_text(json.dumps([{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/b", "json": {"x": 1}}]))
    (tmp_path / "adir").mkdir()
    cp = tf("run", tape, "--mode", "http", "--key-file", key, "--report", str(tmp_path / "adir"), "--",
            *[a.replace("{seen}", str(tmp_path / "seen.json")) for a in http_agent(str(script))], TRUMANFLOW_FAULT_URL="/b$")
    assert cp.returncode == 3, f"exit {cp.returncode}: the report error hid the replay error\n{cp.stderr[-400:]}"


# ==== QA item 14: other key aliases ===============================================================================================
@pytest.mark.parametrize("recorded,agent", [({"items": ["x"]}, {"items[0]": "x"}), ({"a": {"b": 1}}, {"a/b": 1}),
                                            ({"a": {"b": 1}}, {"a": {"b.": 1}})], ids=["bracket-index", "slash", "trailing-dot"])
def test_r6_49_literal_keys_do_not_alias_nested_fields(tmp_path, recorded, agent):
    """Item 14 beyond the dot: a literal `items[0]` key against an array, `a/b` (a JSON-pointer-like key) against a
    nested field, and a key that ends in the separator."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/save", recorded)], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/save", "json": agent}],
            "--fail-on", "fields,values", key=key)
    assert r.rc == 1, f"{agent} matched {recorded}\n{r.explain()}"


# ==== QA item 15: exact decimals =================================================================================================
@pytest.mark.parametrize("recorded,agent,same", [
    ('{"to":9007199254740993}', '{"to":9007199254740992}', False),
    ('{"amount":0.3}', '{"amount":0.30000000000000004}', False),
    ('{"amount":100}', '{"amount":1e2}', True),
    ('{"amount":25.00}', '{"amount":25}', True),
], ids=["ids-beyond-2^53", "float-noise", "exponent-equal", "trailing-zeros-equal"])
def test_r6_50_numbers_compare_as_exact_decimals(tmp_path, recorded, agent, same):
    """PRODUCT.md "as exact decimals: 25.00 = 25". An account id beyond 2^53 sent as a JSON number collapses to its
    neighbour as a float, so the wrong account matches. `1e2` = `100` and `25.00` = `25` are guards."""
    e = entry(method="POST", url=H + "/pay", post=recorded, post_mime="application/json", body='{"ok":true}', mime="application/json", rtype="Fetch")
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"},
                             {"method": "POST", "path": "/pay", "raw": agent, "headers": {"Content-Type": "application/json"}}],
            "--fail-on", "values", key=key)
    assert (r.rc == 0) == same, f"{recorded} vs {agent}: {'should match' if same else 'must differ'}\n{r.explain()}"


# ==== QA item 16: device-flow codes in other spellings =====================================================================
@pytest.mark.parametrize("field,kind", [("User-Code", "form"), ("USER_CODE", "form"), ("userCode", "json"), ("deviceCode", "json")])
def test_r6_51_device_flow_code_in_other_spellings(tmp_path, field, kind):
    """Item 16 beyond the hyphen: header-case and upper-case form fields, and the camelCase JSON fields device-flow
    SDKs post (`userCode`, `deviceCode`). A4.3: a credential, replaced everywhere, so the page echo loses it too."""
    code = "WDJB-MJHT"
    post, mime = (f"{field}={code}", "application/x-www-form-urlencoded") if kind == "form" else (json.dumps({field: code}), "application/json")
    es = _timed([page("/device"), entry(method="POST", url=H + "/device", post=post, post_mime=mime,
                                        body=f"<!doctype html><p>Device {code} connected</p>", rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    assert code not in _tape_text(tape), f"the {field} value survives in the tape"


# ==== Antigravity leads on 0f8b0ff (read-only hunt on a scratch copy), each reproduced as a test ===================================
# Antigravity's claims are leads, not findings: a lead counts once its test below fails on the build.
def test_r6_60_placeholder_numbers_that_prefix_each_other_are_not_typing(tmp_path):
    """Lead 4A. On the recorded side the diff still builds chains from redacted URLs, where `tfredacted-field-1` is a
    prefix of `tfredacted-field-10`. A person compares two cities: `?city=ann`, eight other personal reads on another
    path (`/avatar?user=u1..u8`, placeholders 2-9), then `?city=bob` (placeholder 10) and back to `?city=ann`, each
    within 2 s. `1 -> 10 -> 1` looks like typing and backspace, so `city=bob` stops being a required step: an agent
    that never looks at Bob's city passes."""
    es = [page("/a"), entry(url=H + "/s?city=ann", body="{}", mime="application/json", rtype="Fetch")]
    es += [entry(url=H + f"/avatar?user=u{i}", body="{}", mime="application/json", rtype="Fetch") for i in range(1, 9)]
    es += [entry(url=H + "/s?city=bob", body="{}", mime="application/json", rtype="Fetch"),
           entry(url=H + "/s?city=ann", body="{}", mime="application/json", rtype="Fetch")]
    starts = [0, 3] + [3.1 + 0.1 * i for i in range(8)] + [4.2, 5.4]
    tape, key = redact(tmp_path, _timed(es, starts))
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/s?city=ann"}] + \
        [{"method": "GET", "path": f"/avatar?user=u{i}"} for i in range(1, 9)] + [{"method": "GET", "path": "/s?city=ann"}]
    r = run(tmp_path, tape, script, "--fail-on", "missed", key=key)
    assert r.rc == 1, f"skipping ?city=bob passed: placeholders 1 -> 10 -> 1 read as typing\n{r.explain()}"


@pytest.mark.parametrize("vals,other", [(["1", "12", "123", "東京"], "123"), (["아", "아마", "김"], "아마")],
                         ids=["digits-to-kanji", "syllables-to-another-syllable"])
def test_r6_61_a_last_step_from_non_composable_input_is_not_a_conversion(tmp_path, vals, other):
    """Lead 3B, A6.4: the replaced run must be composable input (Latin, kana, Hangul jamo). Digits (an id
    enumeration, A4.1b: digits never compose) and finished Hangul syllables aren't, so the reads before the last
    value are off-script."""
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    assert other not in {_val(u) for u in _folded(r)} and r.rc == 1, f"the read of {other} folded\n{r.explain()}"


def test_r6_62_whole_kana_words_swapped_mid_chain_are_not_composition(tmp_path):
    """Lead 3A, A6.5a: `さとう, すずき, たなか, 東京` swaps whole kana words (three other users) on the way to
    the person's 東京. None composes into the next; expect the three reads off-script."""
    vals = ["さとう", "すずき", "たなか", "東京"]
    tape, key = _one_read(tmp_path, "q", vals[-1], path="/api/user")
    r = run(tmp_path, tape, _reads("q", vals, path="/api/user"), *RECIPE, key=key)
    folded = {_val(u) for u in _folded(r)} & set(vals[:-1])
    assert r.rc == 1 and not folded, f"kana words folded: {sorted(folded)}\n{r.explain()}"


@pytest.mark.parametrize("vals", [
    ["ㅈ", "저", "전", "전ㅎ", "전호", "전화", "전화ㅂ", "전화버", "전화번", "전화번ㅎ", "전화번호"],
    ["ㅁ", "마", "만", "많", "많ㄷ", "많다"],
    ["ㄱ", "기", "김", "김ㅊ", "김치", "김침", "김치", "김치ㅉ", "김치찌", "김치찌ㄱ", "김치찌개"],
    ["ひ", "ひと", "ひとび", "ひとびと", "人々", "人々へ"],
], ids=["hangul-compound-vowel", "hangul-compound-final", "hangul-jamo-backspace", "kanji-iteration-mark"])
def test_r6_63_more_composition_steps_fold(tmp_path, vals):
    """Lead 6, A6.5b (Hangul jamo combining in place, a jamo deleted inside the last syllable, and 々 as Han):
    false FAILs on everyday words: 전화번호 (phone number: ㅗ + ㅏ make the compound vowel ㅘ, so
    전호 -> 전화 swaps a letter rather than adding one), 많다 (ㄴ + ㅎ make the compound final ㄶ), a jamo typed and
    deleted (김치 -> 김침 -> 김치), and Japanese 人々 (the iteration mark 々 isn't named CJK).
    Flipped by #90 (AC 46): A6.5b applies to the recorded side only. An agent run like these folds only proper
    string prefixes of the on-tape value (`전`, `전화`, `전화번` before `전화번호`); the rest are off-script."""
    _flip(tmp_path, vals)


@pytest.mark.parametrize("param", ["city", "name"])
def test_r6_64_background_write_between_keystrokes_gives_the_same_result_as_q(tmp_path, param):
    """Lead 7B, A5.1 x `--background`: a same-origin analytics POST between keystrokes ends the chain when the marks
    are worked out (redact time), but with `--background /analytics` the run doesn't count it as a step, so on `?q=`
    the keystrokes are one typing chain. On `?city=` the first keystrokes stay required."""
    def go(p):
        sub = tmp_path / p
        sub.mkdir(exist_ok=True)
        typed = ["b", "bo", "bos", "bost", "boston"]
        es = [page("/a")] + [entry(url=H + f"/api/s?{p}={v}", body="{}", mime="application/json", rtype="Fetch") for v in typed[:2]]
        es += [_post("/analytics", {"ev": "type"})]
        es += [entry(url=H + f"/api/s?{p}={v}", body="{}", mime="application/json", rtype="Fetch") for v in typed[2:]]
        tape, key = redact(sub, _timed(es, [0, 3, 3.2, 3.3, 3.4, 3.6, 3.8]))
        return run(sub, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/api/s?{p}=boston"}],
                   *RECIPE, "--background", "/analytics", key=key)
    if "q-bg" not in _Q_IGN:
        _Q_IGN["q-bg"] = _sig(go("q"))
    r = go(param)
    assert _sig(r) == _Q_IGN["q-bg"], f"?{param}= with --background differs from ?q=: {_sig(r)} vs {_Q_IGN['q-bg']}\n{r.explain()}"


def test_r6_65_literal_dotted_keys_still_honour_generated_names(tmp_path):
    """Lead 8, a regression from item 14's fix: a literal dotted key is now stored as `["meta.request_id"]`, and
    `last_name()` leaves a trailing quote (`request_id"`), so the generated-by-name rule (`request_id`) no longer
    matches it: a false `values` divergence. The nested `{"meta": {"request_id": ...}}` and flat forms still pass."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/ship", {"meta.request_id": "r-8f1c2a9e"})], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/ship", "json": {"meta.request_id": "r-77ab01cd"}}],
            "--fail-on", "values", key=key)
    assert r.rc == 0, f"the generated name didn't apply to a dotted key\n{r.explain()}"


def test_r6_65b_the_ignore_field_hint_works_when_pasted_into_a_shell(tmp_path):
    """Lead 8, found while triaging: for a literal dotted key the report prints the hint
    `--ignore-field ["shipping.zone"]`. Pasted into a shell, the quotes go and the argument is `[shipping.zone]`, which
    clears nothing (the exact path, quoted, does). The hint has to survive a shell, as the other hints do."""
    import shlex
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/ship", {"shipping.zone": "west"})], [0, 3]))
    script = [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/ship", "json": {"shipping.zone": "east"}}]
    r = run(tmp_path, tape, script, "--fail-on", "values", key=key)
    hint = next(ln for ln in (r.stdout + r.stderr).splitlines() if "--ignore-field" in ln)
    args = shlex.split(hint.split("--ignore-field", 1)[1].rstrip(")"))[:1]
    r2 = run(tmp_path, tape, script, "--fail-on", "values", "--ignore-field", *args, key=key, name="hinted")
    assert r2.rc == 0, f"the printed hint ({hint.strip()}) doesn't clear the difference once a shell has read it\n{r2.explain()}"


def test_r6_66_redact_field_on_a_dotted_key_is_removed_everywhere(tmp_path):
    """Lead 8B: `--redact-field b.c` for the literal key `"b.c"` must collect its value as a secret, so the page
    echo loses it too."""
    secret = "secretval123"
    es = _timed([page("/a"), entry(method="POST", url=H + "/save", post=json.dumps({"a": {"b.c": secret}}), post_mime="application/json",
                                   body=f"<!doctype html><p>{secret}</p>", rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es, "tape", "--redact-field", "b.c")
    assert secret not in _tape_text(tape), "the --redact-field value survives in the page echo"


def test_r6_67_numbers_beyond_28_digits_compare_exactly(tmp_path):
    """Lead 5: `Decimal.normalize()` runs at the default 28-digit precision, so 25.0000000000000000000000000001 (29
    significant digits) rounds to 25. PRODUCT.md: exact decimals."""
    e = entry(method="POST", url=H + "/pay", post='{"amount":25.0000000000000000000000000001}', post_mime="application/json",
              body='{"ok":true}', mime="application/json", rtype="Fetch")
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"},
                             {"method": "POST", "path": "/pay", "raw": '{"amount":25}', "headers": {"Content-Type": "application/json"}}],
            "--fail-on", "values", key=key)
    assert r.rc == 1, f"a 29-digit amount compared equal to 25\n{r.explain()}"


def test_r6_68_strict_rejection_is_not_a_query_difference(tmp_path):
    """Lead 9: with `--loose-query --strict`, a request refused for its values (off-script, reason values) still
    carries its query differences, so the report lists a `query` difference for an answer it never served, and
    `--fail-on query` fails. PRODUCT.md: `query` is when the closest recording was served."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(method="POST", url=H + "/cart?view=full", post='{"sku":"A"}',
                                                          post_mime="application/json", body='{"ok":true}', mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart?view=compact", "json": {"sku": "B"}}],
            "--loose-query", "--strict", "--fail-on", "query", key=key)
    assert not r.report.get("query_differences") and r.rc == 0, r.explain()


@pytest.mark.parametrize("sent", ["O%27Neil*+%28Smith%29", "O%27Neil*%20(Smith)"], ids=["URLSearchParams", "new-URL"])
def test_r6_69_url_hidden_value_in_more_browser_encodings(tmp_path, sent):
    """Lead 11: URLSearchParams writes `'` `(` `)` escaped, `*` raw and spaces as `+`; `new URL()` leaves `(` `)` raw
    and spaces as `%20`. The request's own URL is the one the browser sent, so these are the request's encoding; the
    page's canonical link and the beacon echo it."""
    q = f"name={sent}"
    es = _timed([page("/people"),
                 entry(url=H + f"/search?{q}", body=f"<!doctype html><link rel=canonical href='{H}/search?{q}'><h1>Results</h1>",
                       rtype="Document", req_headers={"Referer": H + "/people"}),
                 entry(method="POST", url=H + "/collect", post=json.dumps({"page": f"{H}/search?{q}"}), post_mime="application/json",
                       body="{}", mime="application/json", rtype="Fetch")], [0, 2, 2.2])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape).replace("\\/", "/")
    assert q not in text, f"`{q}` survives in the tape: {text.count(q)} times"


@pytest.mark.parametrize("body,mime,enc", [
    ('{"hint":"enter [472913]","otp":472913}', "application/json", None),
    ('{"otp":472913,"ok":true}', "application/json", "base64"),
], ids=["placeholder-inside-a-string", "base64-json"])
def test_r6_70_numeric_credential_json_stays_valid_in_more_shapes(tmp_path, body, mime, enc):
    """Lead 13A, item 9's fix: `_keep_json` quotes bare placeholders by regex, which also matches one inside a JSON
    string, so the fix gives up and the body stays invalid; a base64-encoded JSON response skips the fix."""
    text = base64.b64encode(body.encode()).decode() if enc else body
    e = entry(url=H + "/api/otp", body=text, mime=mime, rtype="Fetch", encoding=enc)
    tape, key = redact(tmp_path, _timed([e], [0]))
    c = json.loads(_tape_text(tape))["log"]["entries"][0]["response"]["content"]
    out = base64.b64decode(c["text"]).decode() if c.get("encoding") == "base64" else c["text"]
    assert "472913" not in out, f"the OTP survives: {out}"
    json.loads(out)


def test_r6_71_an_equals_sign_in_a_parameter_name_does_not_crash_redaction(tmp_path):
    """Lead 13B: `GET /search?user%3Dname=Alice` decodes to the name `user=name`; the URL-link substitution splits
    the matched `user=name=Alice` on its first `=` and looks up ('user', 'name=Alice'): KeyError, exit 3. A valid
    URL must not crash `redact`."""
    es = _timed([page("/a"), entry(url=H + "/search?user%3Dname=Alice", body="<!doctype html><a href='/search?user=name=Alice'>x</a>",
                                   rtype="Document")], [0, 2])
    redact(tmp_path, es)  # asserts exit 0
