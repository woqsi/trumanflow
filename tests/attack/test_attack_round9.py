# ruff: noqa: E501
"""Round 9 attacks (woqsi/ops#57), written against A7.4 and Eng's fixes for round 8's 15 items (T1-T3, N1-N12)
before they land: each attacks the fix rather than repeating the round-8 case. [T] = typing or folding.
"""

from __future__ import annotations

import json
import os
import sys
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import http_agent, needs_chrome, record_cli, run_cli, tf, traceback_in  # noqa: E402
from driver import entry, har  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import _post, _timed  # noqa: E402
from test_attack_round7 import _RIGHT, _WRONG, SEAL, _har, _save, _side, _transfer_tape  # noqa: E402
from test_attack_round8 import _vals  # noqa: E402


# ==== T1: recorded-side composable input (A6.4), fixed by Eng ===============================================================
@pytest.mark.parametrize("vals", [["김", "김ab", "北京"], ["東京", "東京x", "大阪"], ["さとう", "さとうk", "すずき"]],
                         ids=["hangul-two-letters", "han-stray-letter", "kana-stray-letter"])
def test_r9_01_a_finished_word_with_stray_latin_isnt_composable_input(tmp_path, vals):
    """[T] T1's fix, wider: a finished word (Hangul syllable, Han, kana) with stray Latin letters isn't composable
    input, so a quick switch to another word isn't a conversion. An agent that makes only the last search must miss
    the two before it."""
    es = _timed([page("/a")] + [entry(url=H + "/search?q=" + quote(v), body="{}", mime="application/json", rtype="Fetch") for v in vals],
                [0, 3, 3.3, 3.6])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/search?q=" + quote(vals[-1])}], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"{vals}: an agent skipping two searches passed\n{r.explain()}"


def test_r9_02_real_romaji_after_a_kanji_word_still_composes(tmp_path):
    """[T] T1 guard: the person typed `東京`, then `t`, which the IME turned into `と`, then converted to `都`:
    `東京, 東京t, 東京と, 東京都`. The trailing Latin run is composable input; the recorded keystrokes stay optional,
    and an agent that fills `東京都` matches."""
    vals = ["東京", "東京t", "東京と", "東京都"]
    es = _timed([page("/a")] + [entry(url=H + "/search?q=" + quote(v), body="{}", mime="application/json", rtype="Fetch") for v in vals],
                [0, 3, 3.2, 3.4, 3.6])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/search?q=" + quote(vals[-1])}], "--fail-on", "missed", key=key)
    assert r.rc == 0, f"a real IME sequence after a kanji word lost its fold\n{r.explain()}"


# ==== T2: another parameter changing ends the run (#90) ====================================================================
@pytest.mark.parametrize("seq,fold", [
    ([("c", ""), ("c", "&lang=en"), ("ca", "&lang=en"), ("cat", "&lang=en")], {"q=c&lang=en", "q=ca&lang=en"}),
    ([("c", "&lang=en"), ("ca", "&lang=en"), ("cat", "")], set()),
    ([("c", "&lang=en"), ("ca", "&lang=en"), ("cat", "&lang=en")], {"q=c&lang=en", "q=ca&lang=en"}),
], ids=["parameter-added", "parameter-removed", "same-parameters"])
def test_r9_10_adding_or_removing_a_parameter_ends_the_run(tmp_path, seq, fold):
    """[T] T2's fix, wider: a parameter added or removed between reads also changes the box. On the tape:
    `cat&lang=en` and `cat`. Only reads with the same other parameters as an on-tape read in their run fold."""
    es = _timed([page("/a"), entry(url=H + "/search?q=cat&lang=en", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/search?q=cat", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/search?q={q}{extra}"} for q, extra in seq]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    got = {f["url"].split("?", 1)[1] for f in r.report.get("folded") or []}
    assert got == fold, f"folded {sorted(got)}, expected {sorted(fold)}\n{r.explain()}"


def test_r9_11_parameter_order_doesnt_end_the_run(tmp_path):
    """[T] T2 guard: the same parameters in another order are the same box (`?q=c&lang=en`, `?lang=en&q=ca`,
    `?q=cat&lang=en`): `c` and `ca` fold."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/search?q=cat&lang=en", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": p} for p in ("/search?q=c&lang=en", "/search?lang=en&q=ca", "/search?q=cat&lang=en")]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert r.rc == 0 and _vals(r.report.get("folded"), "q") == {"c", "ca"}, r.explain()


# ==== T3 and N7: repeats answered in recorded order ============================================================================
@pytest.mark.parametrize("name", ["_", "t", "rand", "utm_source"])
def test_r9_20_other_generated_names_keep_the_recorded_order(tmp_path, name):
    """[T] T3's fix, wider: other built-in cache-buster names (`_`, jQuery's; `t`; `rand`; `utm_*`) with prefix-
    related values (`1`, then `12`) are repeats, answered in recorded order."""
    es = _timed([page("/a"), entry(url=H + f"/poll?{name}=1", body='{"n":1}', mime="application/json", rtype="Fetch"),
                 entry(url=H + f"/poll?{name}=12", body='{"n":2}', mime="application/json", rtype="Fetch")], [0, 3, 3.5])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/poll?{name}=x1"}, {"method": "GET", "path": f"/poll?{name}=x2"}], key=key)
    bodies = [b for _, b in (r.seen or [])[1:]]
    assert bodies == ['{"n":1}', '{"n":2}'], f"?{name}=: answers out of recorded order: {bodies}\n{r.explain()}"


def test_r9_21_three_repeats_shuffled_in_the_har_keep_time_order(tmp_path):
    """N7's fix, wider: three answers to one poll, the HAR's entries shuffled (ids and times kept): answers follow
    the recorded times. And two with the same start time follow their ids."""
    es = _timed([page("/a")] + [entry(url=H + "/poll", body=json.dumps({"n": i}), mime="application/json", rtype="Fetch") for i in (1, 2, 3)],
                [0, 3, 6, 6])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    first, *rest = h["log"]["entries"]
    h["log"]["entries"] = [first] + list(reversed(rest))
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": "/poll"}] * 3, key=key)
    bodies = [b for _, b in (r.seen or [])[1:]]
    assert bodies == ['{"n": 1}', '{"n": 2}', '{"n": 3}'], f"answers out of recorded order: {bodies}\n{r.explain()}"


# ==== N1 (A7.4b): more redaction traces ======================================================================================
@pytest.mark.parametrize("trace", ["placeholder-in-a-response", "email-placeholder"])
def test_r9_30_a_trace_anywhere_counts(tmp_path, trace):
    """A7.4b: a placeholder pattern anywhere in the HAR is a trace. Left only in a response body, or only as an email
    placeholder (`tfredacted-email-1@redacted.invalid`), the tape still counts as broken: warning, exit 2 on values."""
    es = _timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"}),
                 entry(url=H + "/api/me", body='{"email":"jane.roe@example.org","note":"hi"}', mime="application/json", rtype="Fetch")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    for k in ("_tfSeal", "_tfTapeId", "_trumanflowRedacted", "_tfHashSecrets"):
        h["log"].pop(k, None)
    import re
    for e in h["log"]["entries"]:
        for k in [k for k in e if k.startswith("_tf")]:
            e.pop(k)
        e["request"]["url"] = re.sub(r"tfredacted-[a-z]+-\d+", "x", e["request"]["url"])
        if e["request"].get("postData"):
            e["request"]["postData"]["text"] = re.sub(r"tfredacted-[a-z]+-\d+", "x", e["request"]["postData"]["text"])
        c = e["response"]["content"]
        if trace == "placeholder-in-a-response" and "/api/me" in e["request"]["url"]:
            c["text"] = '{"note":"tfredacted-field-9"}'
        elif "/api/me" in e["request"]["url"]:
            c["text"] = '{"email":"tfredacted-email-1@redacted.invalid"}'
        else:
            c["text"] = re.sub(r"tfredacted-[a-z]+-\d+(@redacted\.invalid)?", "x", c.get("text") or "")
    _save(tape, h)
    side = _side(tape)
    side.pop("seal", None)
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "values", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"{trace}: a traced tape without a seal ran as plain (exit {r.rc})\n{r.explain()}"


# ==== N2: entry ids ===============================================================================================================
@pytest.mark.parametrize("ids", [[0, 1, 1, 2], [0, 1, -1, 2], [0, 1, "x", 2], [0, 1, None, 2]], ids=["duplicate-read", "negative", "string", "missing"])
def test_r9_40_odd_entry_ids_never_merge_steps(tmp_path, ids):
    """N2's fix, wider: duplicate ids on reads, a negative id, a string id, a missing id. Either the HAR is refused
    (exit 2, one line) or each entry stays its own step: an agent that skips `/api/b` misses it."""
    es = _timed([page("/a"), entry(url=H + "/api/a", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/b", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/c", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 4, 5])
    h = har(*es)
    for e, i in zip(h["log"]["entries"], ids):
        if i is None:
            e.pop("_index", None)
        else:
            e["_index"] = i
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(h))
    key = str(tmp_path / "k")
    cp = tf("redact", str(raw), str(tmp_path / "t"), "--key-file", key)
    assert cp.returncode in (0, 2) and not traceback_in(cp.stdout + cp.stderr), cp.stderr[-400:]
    if cp.returncode == 2:
        return
    r = run(tmp_path, str(tmp_path / "t"), [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/a"}, {"method": "GET", "path": "/api/c"}],
            "--fail-on", "missed", key=key)
    assert r.rc == 1 and "/api/b" in json.dumps(r.report.get("missed") or []), f"ids {ids}: /api/b isn't missed\n{r.explain()}"


# ==== N3: secret shapes after decoding ==============================================================================================
@pytest.mark.parametrize("raw", ["ghp%5fZq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu", "%67hp_Zq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu"],
                         ids=["lower-case-hex", "escaped-letter"])
def test_r9_50_escaped_secret_shapes_in_more_spellings(tmp_path, raw):
    """N3's fix ("check secret shapes against the decoded value"), wider: lower-case hex (`%5f`) and an escaped letter
    (`%67` for `g`). The report and output must not carry the token. (Escaped twice, `%255F`, isn't the token: the
    value the server gets is the literal text `ghp%5F…`.)"""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/x?note=" + raw}], "--fail-on", "any", key=key)
    assert "Zq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu" not in json.dumps(r.report) + r.stdout + r.stderr, f"{raw[:10]}...: the token is in the report"


# ==== N4: re-redaction keeps every hash ================================================================================================
@pytest.mark.parametrize("url,agent", [("/reset/rst9f2a7c4e1b8d", "/reset/rst9f2a7c4e1b8d"), ("/api/user?code=482913", "/api/user?code=482913")],
                         ids=["sensitive-path-segment", "personal-query-value"])
def test_r9_60_re_redacting_keeps_other_hashes(tmp_path, url, agent):
    """N4's fix, wider: a token after `/reset/` and a personal query value (`code`). Redacted, then redacted again
    with the tape's own key: the identical agent still passes `--strict`."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + url, body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    again = str(tmp_path / "again")
    cp = tf("redact", os.path.join(tape, "tape.har"), again, "--key-file", key)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    r = run(tmp_path, again, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": agent}], "--strict", "--fail-on", "off-script,values", key=key)
    assert r.rc == 0, f"the identical agent fails after re-redaction ({url})\n{r.explain()}"


# ==== N5: a crash while the agent waits =============================================================================================
@needs_chrome
@pytest.mark.parametrize("mode", ["browser", "both"])
def test_r9_70_a_crash_while_the_agent_waits_ends_the_run(tmp_path, mode):
    """N5's fix, wider: `--mode both`, and a long `--timeout` (300 s): a crashed replay Chrome still ends the run
    promptly with exit 3, without waiting for the agent."""
    import subprocess
    import time as _t

    from contract_kit import tf_env
    from driver import ROOT, write_tape
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0), dict(entry(url=H + "/api/x", body="{}", mime="application/json", rtype="Fetch"), _index=1)]}}, H + "/")
    waiter = os.path.join(str(tmp_path), "waiter.py")
    open(waiter, "w").write("import subprocess, sys, time\n"
                            f"subprocess.run([sys.executable, {os.path.join(SITES, 'browser_end_agent.py')!r}, 'crash', {H + '/api/x'!r}])\n"
                            "time.sleep(90)\n")
    t0 = _t.time()
    cp = subprocess.run([sys.executable, "-m", "trumanflow", "run", tape, "--mode", mode, "--timeout", "300", "--quiet", "--", sys.executable, waiter],
                        env=tf_env(), cwd=ROOT, capture_output=True, text=True, timeout=150)
    assert cp.returncode == 3 and _t.time() - t0 < 45, f"{mode}: exit {cp.returncode} after {_t.time() - t0:.0f} s"


# ==== N6: numeric credentials in GraphQL variables ===================================================================================
@pytest.mark.parametrize("variables,num", [('{"input":{"otp":472913}}', "472913"), ('{"pin":4729}', "4729"), ('{"input":{"otp":4.72913E5}}', "4.72913E5")],
                         ids=["nested", "pin", "nested-exponent"])
def test_r9_80_numeric_credentials_in_more_graphql_shapes(tmp_path, variables, num):
    """N6's fix, wider: nested under `input`, a 4-digit `pin` (AC 24: 4 or more characters), an upper-case exponent.
    The value is gone and the variables still parse."""
    from urllib.parse import parse_qs, urlsplit
    url = H + "/graphql?query=" + quote("mutation V($input:I){verify(input:$input)}") + "&variables=" + quote(variables)
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=url, body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    got = parse_qs(urlsplit(_har(tape)["log"]["entries"][1]["request"]["url"]).query)["variables"][0]
    assert num not in got, f"the credential survives: {got}"
    json.loads(got)


# ==== N8: keys for a bare tape.har ====================================================================================================
def test_r9_90_a_bare_tape_har_with_trumanflow_key(tmp_path):
    """N8's fix, wider: `run …/tape.har` with the key in TRUMANFLOW_KEY verifies and checks values."""
    tape, key = _transfer_tape(tmp_path)
    hexkey = open(key, encoding="utf-8").read().strip()
    script = tmp_path / "s.json"
    script.write_text(json.dumps(_WRONG))
    r = run_cli(os.path.join(tape, "tape.har"), http_agent(str(script)), "--fail-on", "values", mode="http", TRUMANFLOW_KEY=hexkey)
    assert r.rc == 1 and SEAL not in r.stderr, f"a bare tape.har with TRUMANFLOW_KEY didn't check values\n{r.explain()}"


def test_r9_91_a_sidecar_copied_from_another_tape_never_verifies(tmp_path):
    """N8's other half: tape A's trumanflow.json copied into tape B's folder, with B's key at hand. The HAR names
    B; the sidecar names A. Never a silent pass: the warning, or a refused key (exit 2)."""
    tape_a, _ = _transfer_tape(tmp_path, "a")
    tape_b, key_b = _transfer_tape(tmp_path, "b")
    json.dump(_side(tape_a), open(os.path.join(tape_b, "trumanflow.json"), "w"))
    r = run(tmp_path, tape_b, _WRONG, "--fail-on", "values", key=key_b)
    assert r.rc == 2 or (r.rc == 1 and SEAL in r.stderr), f"a copied sidecar: exit {r.rc}\n{r.explain()}"


# ==== N9 and N10: more spellings ==========================================================================================================
@pytest.mark.parametrize("form", ["O&#x0027;Neil", "O%2527Neil", "O&#39Neil"], ids=["zero-padded-hex", "double-percent", "entity-without-semicolon"])
def test_r9_100_still_more_apostrophes(tmp_path, form):
    """N9's fix, wider: a zero-padded hex entity, a percent-escape escaped twice, a decimal entity without its `;`
    (HTML5 accepts it)."""
    body = "<!doctype html><a href=\"/search?name=" + form + "\">x</a>"
    tape, key = redact(tmp_path, _timed([page("/people"), entry(url=H + "/search?name=O%27Neil", body=body, rtype="Document")], [0, 2]))
    assert "Neil" not in _tape_text(tape).split("<a href=")[-1], f"the hidden name survives as {form}"


@pytest.mark.parametrize("sent,echo", [("472913", "4.72913e+5"), ("472913", "472913.00"), ("472913", "+472913")],
                         ids=["exponent-with-plus", "trailing-zeros", "leading-plus"])
def test_r9_101_more_echo_formats(tmp_path, sent, echo):
    """N10's fix (A7.4c), wider: the same number echoed as `4.72913e+5`, `472913.00`, `+472913`. Grouped forms are a
    documented limit; these aren't."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/otp", post='{"otp":' + sent + '}', post_mime="application/json",
                                   body=f"<!doctype html><p>code {echo} sent</p>", rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es)
    assert f"code {echo} sent" not in _tape_text(tape), f"the OTP echo `{echo}` survives"


# ==== N11: deeper literal keys ===========================================================================================================
def test_r9_110_keep_field_on_a_deeper_literal_key(tmp_path):
    """N11's fix, wider: `{"x": {"a": {"b": v1}, "a.b": v2}}`: `--keep-field '["a.b"]'` (quoted, as the hint prints it)
    keeps only the literal key's value."""
    body = json.dumps({"x": {"a": {"b": "nestedDeep1Zq"}, "a.b": "literalDeep2Zq"}})
    es = _timed([page("/a"), entry(method="POST", url=H + "/save", post=body, post_mime="application/json", body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    tape, _ = redact(tmp_path, es, "t", "--keep-field", '["a.b"]')
    text = _tape_text(tape)
    assert "literalDeep2Zq" in text and "nestedDeep1Zq" not in text, "--keep-field [\"a.b\"] didn't target the literal key"


# ==== N12: malformed seals ==================================================================================================================
@pytest.mark.parametrize("how", ["entries-not-a-list", "row-of-three", "huge-mac", "seal-null", "seal-a-string", "other-alg"])
def test_r9_120_a_malformed_seal_is_a_broken_seal(tmp_path, how):
    """N12's fix, wider: every malformed seal is a broken seal (warning, exit 2 on `any`), never exit 3."""
    tape, key = _transfer_tape(tmp_path)
    side = _side(tape)
    s = side["seal"]
    if how == "entries-not-a-list":
        s["entries"] = {"a": 1}
    elif how == "row-of-three":
        s["entries"] = [r + [True] for r in s["entries"]]
    elif how == "huge-mac":
        s["mac"] = "f" * 100000
    elif how == "seal-null":
        side["seal"] = None
    elif how == "seal-a-string":
        side["seal"] = "sealed"
    else:
        s["alg"] = "HMAC-MD5"
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "any", key=key)
    assert r.rc == 2 and not traceback_in(r.stdout + r.stderr), f"{how}: exit {r.rc}\n{r.explain()}"


# ==== Codex 11 and 15, wider =================================================================================================================
@needs_chrome
@pytest.mark.parametrize("nest", ["double-nested", "in-a-fragment"])
def test_r9_130_nested_start_url_tokens_in_more_shapes(tmp_path, nest):
    """Codex 11's fix, wider: the reset URL nested twice (`/login?next=/sso?next=/reset/<t>`), or in the start URL's
    fragment (`#next=/reset/<t>`). trumanflow.json keeps no token."""
    from contract_site import ContractSite
    site = ContractSite().start()
    try:
        tok = site.reset_token
        inner = quote(f"/reset/{tok}", safe="")
        url = f"{site.url}/login?next=" + quote(f"/sso?next={inner}", safe="") if nest == "double-nested" else f"{site.url}/login#next={inner}"

        async def nothing(port):
            import asyncio
            await asyncio.sleep(3)
        rec = record_cli(str(tmp_path / "t"), nothing, "--start-url", url, "--key-file", str(tmp_path / "k"))
    finally:
        site.stop()
    assert tok not in open(os.path.join(rec["dir"], "trumanflow.json"), encoding="utf-8").read(), f"{nest}: the token is in trumanflow.json"


@needs_chrome
def test_r9_131_a_clean_close_with_several_pending_requests(tmp_path):
    """Codex 15's fix, wider: three fetches pending when the agent closes Chrome cleanly. No replay error, no exit 3."""
    from driver import write_tape
    es = [dict(page("/"), _index=0)] + [dict(entry(url=H + f"/api/s{i}", body="{}", mime="application/json", rtype="Fetch"), _index=i) for i in (1, 2, 3)]
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [], "entries": es}}, H + "/")
    agent = [sys.executable, os.path.join(SITES, "browser_end_agent.py"), "close-pending"] + [H + f"/api/s{i}" for i in (1, 2, 3)]
    r = run_cli(tape, agent, timeout=60)
    assert r.rc != 3, f"a clean close with three pending requests became a replay error\n{r.explain()}"


# ==== white-box on 6b07571..d435db2 ==========================================================================================
def test_r9_140_an_escaped_secret_in_an_agent_urls_path(tmp_path):
    """N3's fix checks secret shapes on decoded query values; the path still goes to the scrub as written. An agent's
    `GET /api/tokens/ghp%5F…/revoke` (not on the tape) is listed in the report with the token."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/tokens/ghp%5FZq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu/revoke"}],
            "--fail-on", "any", key=key)
    assert "Zq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu" not in json.dumps(r.report) + r.stdout + r.stderr, "an escaped token in the path is in the report"


def test_r9_141_a_plain_keep_name_doesnt_reach_a_literal_dotted_key(tmp_path):
    """N11's fix: a plain name keeps "a field of that name at any depth". `--keep-field b` matches the last part of
    the literal key `"a.b"` (whose name is `a.b`, not `b`), so its value is kept unredacted. Keeping is a leak when
    it's wider than asked."""
    body = json.dumps({"a.b": "literalKeep9Zq", "b": "plainKeep9Zq"})
    es = _timed([page("/a"), entry(method="POST", url=H + "/save", post=body, post_mime="application/json", body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    tape, _ = redact(tmp_path, es, "t", "--keep-field", "b")
    text = _tape_text(tape)
    assert "plainKeep9Zq" in text and "literalKeep9Zq" not in text, "--keep-field b reached the literal key \"a.b\""


# ==== Grok leads on d435db2 (a one-time read-only pass Akhil approved on 9 Dec; scratch copy of src and tests only) ===========
# Grok's claims are leads, not findings: a lead counts once its test below fails on the build. [T] = typing or folding.
def test_r9_150_a_latin_letter_after_a_finished_syllable_isnt_composed_into_the_next(tmp_path):
    """[T, recorded side] Grok 1: `김`, `김a`, `김치` (quick reads). T1's fix checks the replaced tail for finished
    text, but with k=1 the tail is only `a`, so `김a -> 김치` passes as Latin -> Hangul composition and `김`, `김a`
    become optional. A Korean IME never leaves a Latin letter in the box (the `a` key is ㅁ)."""
    vals = ["김", "김a", "김치"]
    es = _timed([page("/a")] + [entry(url=H + "/search?q=" + quote(v), body="{}", mime="application/json", rtype="Fetch") for v in vals],
                [0, 3, 3.3, 3.6])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/search?q=" + quote(vals[-1])}], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"an agent skipping two searches passed\n{r.explain()}"


@pytest.mark.parametrize("trace", ["tf-from-netlog", "tf-background"])
def test_r9_151_other_trumanflow_traces_count(tmp_path, trace):
    """Grok 3, A7.4b ("only a HAR with no trace of trumanflow is a plain unsealed HAR"): every `_tf*` metadata and
    placeholder stripped, but `_tfFrom: netlog` or `_tfBackground: true` left on the transfer, which makes it
    background. The tape still shows trumanflow, so the seal is broken (warning, exit 2 on `any`)."""
    import re
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    for k in ("_tfSeal", "_tfTapeId", "_trumanflowRedacted", "_tfHashSecrets"):
        h["log"].pop(k, None)
    for e in h["log"]["entries"]:
        for k in [k for k in e if k.startswith("_tf")]:
            e.pop(k)
        e["request"]["url"] = re.sub(r"tfredacted-[a-z]+-\d+", "x", e["request"]["url"])
        if e["request"].get("postData"):
            e["request"]["postData"]["text"] = re.sub(r"tfredacted-[a-z]+-\d+", "x", e["request"]["postData"]["text"])
    h["log"]["entries"][1]["_tfFrom" if trace == "tf-from-netlog" else "_tfBackground"] = "netlog" if trace == "tf-from-netlog" else True
    _save(tape, h)
    side = _side(tape)
    side.pop("seal", None)
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], "--fail-on", "any", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"{trace}: a trumanflow-traced tape ran as plain (exit {r.rc})\n{r.explain()}"


def test_r9_152_a_repeated_cache_buster_is_generated_every_time(tmp_path):
    """Grok 4: `/poll?ts=1&ts=2` then `/poll?ts=3&ts=4`. The second `ts` is stored as `ts[1]`, whose last name is `1`,
    so it isn't generated: an agent polling `?ts=9&ts=8` twice is off-script and both polls are missed."""
    es = _timed([page("/a"), entry(url=H + "/poll?ts=1&ts=2", body="[]", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/poll?ts=3&ts=4", body="[]", mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": "/poll?ts=9&ts=8"}] * 2, "--fail-on", "missed,off-script", key=key)
    assert r.rc == 0, f"a repeated cache-buster was compared\n{r.explain()}"


@pytest.mark.parametrize("nested", ["reset/rst916a8764edfd37af81875644936a", "%252Freset%252Frst916a8764edfd37af81875644936a"],
                         ids=["relative-path", "double-encoded"])
def test_r9_153_run_masks_a_nested_start_url_in_other_forms(tmp_path, nested):
    """Grok 6: a start URL whose `next` holds the reset path relatively (`reset/<t>`) or encoded twice
    (`%252Freset%252F<t>`): the nested-URL walker needs a leading `/` or `://` after one decode, so `run` prints the
    token."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], "--start-url", f"{H}/login?next={nested}", key=key)
    assert "rst916a8764edfd37af81875644936a" not in r.stdout + r.stderr, f"run printed the nested token ({nested[:12]}...)"


@pytest.mark.parametrize("form", ["O%5Cu0027Neil", "O%26%2339%3BNeil"], ids=["percent-encoded-js-escape", "percent-encoded-entity"])
def test_r9_154_escapes_inside_a_percent_encoded_link(tmp_path, form):
    """Grok 7: the escape is itself percent-encoded in a later link (`O%5Cu0027Neil`, `O%26%2339%3BNeil`). The decoder
    runs JS and HTML unescaping only before percent-decoding, so the name survives."""
    body = "<!doctype html><a href=\"/search?name=" + form + "\">x</a>"
    tape, key = redact(tmp_path, _timed([page("/people"), entry(url=H + "/search?name=O%27Neil", body=body, rtype="Document")], [0, 2]))
    assert "Neil" not in _tape_text(tape).split("<a href=")[-1], f"the hidden name survives as {form}"


@pytest.mark.parametrize("where", ["json-unicode-escapes-in-the-request", "html-entities-in-the-echo"])
def test_r9_155_an_otp_written_in_escapes(tmp_path, where):
    """Grok 8: the OTP 472913 written as JSON `\\u0034\\u0037...` in a request body string, or as HTML entities
    `&#52;&#55;...` in the page echo. Replacement looks for the plain text and for html.escape / json.dumps forms."""
    otp = "472913"
    if where.startswith("json"):
        post = '{"otp":"' + "".join(f"\\u{ord(c):04x}" for c in otp) + '"}'
        echo = "<p>sent</p>"
    else:
        post = '{"otp":"' + otp + '"}'
        echo = "<p>code " + "".join(f"&#{ord(c)};" for c in otp) + " sent</p>"
    es = _timed([page("/a"), entry(method="POST", url=H + "/otp", post=post, post_mime="application/json", body="<!doctype html>" + echo,
                                   rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    import html as _h
    decoded = _h.unescape(json.loads(text)["log"]["entries"][1]["response"]["content"]["text"])
    req = json.loads(json.loads(text)["log"]["entries"][1]["request"]["postData"]["text"])
    assert otp not in decoded and req.get("otp") != otp, f"{where}: the OTP survives"


@pytest.mark.parametrize("num", ["1e1000000", "9" * 5000], ids=["huge-exponent", "5000-digit-integer"])
def test_r9_156_huge_numbers_in_a_request_body_redact(tmp_path, num):
    """Grok 9 (it claims OverflowError; Python's float() gives inf, but int parsing has a 4300-digit limit): a
    request body with `1e1000000` or a 5000-digit integer redacts without an internal error."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/m", post='{"id":' + num + '}', post_mime="application/json", body="{}",
                                   mime="application/json", rtype="Fetch")], [0, 3])
    redact(tmp_path, es)  # asserts exit 0
