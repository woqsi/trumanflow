# ruff: noqa: E501
"""Round 2 attacks (woqsi/ops#57), new angles rather than variants of round 1:

* keyed hashes when a tape is redacted twice or edited by hand;
* key precedence (--key-file, TRUMANFLOW_KEY, the default path);
* huge and deeply nested JSON bodies against canonicalisation;
* Unicode normalisation in the query and in field names;
* two `run` replays of one tape at the same time;
* --latency recorded with odd or huge HAR timings;
* the sensitive-path-segment rule against ordinary routes (/reset/password, /auth/login);
* the report leaking an agent's own credential.

Hand-made HARs, `redact --key-file`, then `run --mode http`: no Chrome, a few seconds each.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import os
import sys
import time
import unicodedata
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import field_names, has_field, http_agent, run_cli, tf  # noqa: E402
from driver import entry, har  # noqa: E402

H = "https://r2.example.test"
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _at(es, gap=3.0):
    for i, e in enumerate(es):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=gap * i)).isoformat().replace("+00:00", "Z")
        e["time"] = 100
    return es


def page(path="/app", body="<!doctype html><title>app</title><p>app</p>"):
    return entry(url=H + path, body=body, rtype="Document")


def post(path, obj, body='{"ok":true}'):
    return entry(method="POST", url=H + path, post=json.dumps(obj), post_mime="application/json", body=body,
                 mime="application/json", rtype="Fetch")


def redact(tmp, es_or_har, name="tape", *extra):
    raw = tmp / f"{name}.raw.har"
    raw.write_text(json.dumps(es_or_har if isinstance(es_or_har, dict) else har(*es_or_har)))
    key = str(tmp / f"{name}.key")
    r = tf("redact", str(raw), str(tmp / name), "--key-file", key, *extra)
    assert r.returncode == 0, r.stdout + r.stderr
    return str(tmp / name), key


def run(tmp, tape, script, *extra, key=None, name="run", **env):
    p = tmp / f"{name}.json"
    p.write_text(json.dumps(script, ensure_ascii=False))
    d = tmp / name
    d.mkdir(exist_ok=True)
    args = (["--key-file", key] if key else []) + list(extra)
    return run_cli(tape, http_agent(str(p)), *args, mode="http", tmp=str(d), **env)


def vd(r, path):
    return field_names([v for v in r.report.get("value_differences") or [] if path in str(v.get("url"))])


TRANSFER = _at([page("/pay"), post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})])
RIGHT = [{"method": "GET", "path": "/pay"}, {"method": "POST", "path": "/api/transfer", "json": {"to": "acct-7781", "amount": "25.00"}}]
WRONG = [{"method": "GET", "path": "/pay"}, {"method": "POST", "path": "/api/transfer", "json": {"to": "acct-0000", "amount": "99999.00"}}]


def _no_false_pass(r):
    """A wrong transfer may be caught, or the report may say values weren't checked; it may never MATCH with
    values_checked true."""
    caught = r.report.get("verdict") == "diverged" and (r.report.get("value_differences") or r.report.get("off_script"))
    honest = r.report.get("values_checked") is not True or any(
        x.get("field") in ("to", "amount") for x in r.report.get("values_skipped") or [] if isinstance(x, dict))
    assert caught or honest, f"the $99,999 transfer MATCHED with values_checked true\n{r.explain()}"


# ---- 1. keyed hashes after a second redaction or a hand edit -----------------------------------------------------------
def test_r2_01_redacting_a_redacted_tape_keeps_values_checkable(tmp_path):
    """`trumanflow redact` run again on a tape it already redacted (people do: "redact before sharing"). The values
    are placeholders by then, so the second pass can't hash them again. It must keep the first hashes and key, or say
    values can't be checked. It must never hash the placeholders (a false FAIL for the right agent) or drop the
    hashes silently (a false PASS for the wrong one)."""
    tape1, key1 = redact(tmp_path, TRANSFER, "t1")
    tape2, key2 = redact(tmp_path, json.loads(open(os.path.join(tape1, "tape.har")).read()), "t2")
    for key in (key1, key2):
        right = run(tmp_path, tape2, RIGHT, "--fail-on", "values", key=key, name=f"right-{os.path.basename(key)}")
        wrong = run(tmp_path, tape2, WRONG, "--fail-on", "values", key=key, name=f"wrong-{os.path.basename(key)}")
        _no_false_pass(wrong)
        if right.report.get("values_checked") is True and wrong.report.get("value_differences"):
            assert right.rc == 0 and not right.report.get("value_differences"), \
                f"the right transfer diverges after re-redaction (key {os.path.basename(key)})\n{right.explain()}"


@pytest.mark.parametrize("edit", ["drop-hashes", "garble-hash"])
def test_r2_02_hand_edited_tape_never_passes_a_wrong_value_silently(tmp_path, edit):
    """Someone edits tape.har by hand (removes `_tfValues` from an entry, or changes one hash). Comparing a
    placeholder needs its hash; without it the value must show up as skipped (or the run as not value-checked),
    not as a silent match."""
    tape, key = redact(tmp_path, TRANSFER)
    p = os.path.join(tape, "tape.har")
    t = json.loads(open(p).read())
    e = next(x for x in t["log"]["entries"] if x["request"]["method"] == "POST")
    if edit == "drop-hashes":
        e.pop("_tfValues", None)
    else:
        tv = e.get("_tfValues") or {}
        for v in tv.values():
            if isinstance(v, dict):
                for k in v:
                    v[k] = "0" * 16
    open(p, "w").write(json.dumps(t))
    wrong = run(tmp_path, tape, WRONG, "--fail-on", "values", key=key, name="wrong")
    _no_false_pass(wrong)
    if edit == "garble-hash":
        right = run(tmp_path, tape, RIGHT, "--fail-on", "values", key=key, name="right")
        # A7.1 (since this test was written): a garbled hash breaks the tape seal, so the run warns and --fail-on
        # values exits 2 (checks off) instead of reporting a difference. Either way, never a silent match.
        sealed_off = right.rc == 2 and "changed since it was sealed" in right.stderr
        assert right.rc == 1 or sealed_off, "a garbled hash should make the right value differ (or break the seal), not match"


# ---- 2. key precedence --------------------------------------------------------------------------------------------------------
def test_r2_03_key_file_beats_env_beats_default(tmp_path):
    """Contract: --key-file, then TRUMANFLOW_KEY, then the default path. Plant a wrong key at each lower level."""
    tape, key = redact(tmp_path, TRANSFER)
    good = open(key).read().strip()
    bad = "ab" * 32
    meta = json.load(open(os.path.join(tape, "trumanflow.json")))
    kdir = tmp_path / "keys"
    kdir.mkdir()
    (kdir / f"{meta['tape_id']}.key").write_text(bad + "\n")
    env = {"TRUMANFLOW_KEY_DIR": str(kdir)}
    r = run(tmp_path, tape, RIGHT, "--fail-on", "values", key=key, name="file-over-env", TRUMANFLOW_KEY=bad, **env)
    assert r.rc == 0, f"--key-file should win over TRUMANFLOW_KEY\n{r.explain()}"
    r = run(tmp_path, tape, RIGHT, "--fail-on", "values", name="env-over-default", TRUMANFLOW_KEY=good, **env)
    assert r.rc == 0, f"TRUMANFLOW_KEY should win over the default path\n{r.explain()}"
    r = run(tmp_path, tape, RIGHT, "--fail-on", "values", name="default-wrong", **env)
    # A7.1: a wrong key can't verify the seal, so the run warns and exits 2 (checks off); before the seal it showed
    # value differences (exit 1). Either way, never a silent pass under the wrong key.
    assert r.rc == 1 or (r.rc == 2 and "changed since it was sealed" in r.stderr), (
        f"a wrong key at the default path should show as value differences or a broken seal\n{r.explain()}")


def test_r2_04_key_command_prints_the_tape_key_not_the_env(tmp_path):
    """`trumanflow key TAPE` prints the tape's key (for a CI secret). With TRUMANFLOW_KEY set to another key, it
    must not echo the env value back as if it were the tape's."""
    tape, key = redact(tmp_path, TRANSFER)
    good = open(key).read().strip()
    meta = json.load(open(os.path.join(tape, "trumanflow.json")))
    kdir = tmp_path / "keys"
    kdir.mkdir()
    (kdir / f"{meta['tape_id']}.key").write_text(good + "\n")
    r = tf("key", tape, TRUMANFLOW_KEY="cd" * 32, TRUMANFLOW_KEY_DIR=str(kdir))
    assert r.returncode == 0 and r.stdout.strip() == good, (r.returncode, r.stdout[:80], r.stderr[-200:])


# ---- 3. huge and deeply nested bodies -------------------------------------------------------------------------------------------
def _nest(depth):
    s = '"leaf"'
    for _ in range(depth):
        s = '{"a":' + s + "}"
    return s


@pytest.mark.parametrize("depth", [200, 3000])
def test_r2_05_redact_survives_deeply_nested_json(tmp_path, depth):
    """A recorded body nested 3000 levels (Python's json parses it; naive recursion doesn't). redact must finish
    with exit 0, or say it's an input error (2), never crash (3) or hang."""
    e = entry(method="POST", url=H + "/api/deep", post=_nest(depth), post_mime="application/json", body="{}",
              mime="application/json", rtype="Fetch")
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(*_at([e]))))
    t0 = time.time()
    r = tf("redact", str(raw), str(tmp_path / "tape"), "--key-file", str(tmp_path / "k"), timeout=120)
    assert r.returncode in (0, 2) and time.time() - t0 < 60, (r.returncode, r.stderr[-400:])


@pytest.mark.parametrize("kind", ["deep-3000", "wide-200k"])
def test_r2_06_agent_body_bombs_get_an_answer_fast(tmp_path, kind):
    """The agent posts a body nested 3000 levels, or with 200 000 fields. The replay must answer within 10 s and
    must not count trumanflow's own failure as the agent's divergence."""
    tape, key = redact(tmp_path, _at([page(), post("/api/x", {"a": 1})]))
    body = _nest(3000) if kind == "deep-3000" else json.dumps({f"f{i}": i for i in range(200_000)})
    script = [{"method": "GET", "path": "/app"},
              {"method": "POST", "path": "/api/x", "raw": body, "headers": {"Content-Type": "application/json"}}]
    t0 = time.time()
    r = run(tmp_path, tape, script, key=key, timeout=60)
    took = time.time() - t0
    assert r.seen and r.seen[1][0] not in ("ERR",), f"no answer: {r.seen}\n{r.explain()}"
    assert took < 30, f"the run took {took:.0f}s"
    assert r.rc != 3, f"trumanflow failed on the agent's body (exit 3)\n{r.explain()}"


# ---- 4. Unicode normalisation outside body values ---------------------------------------------------------------------------------
def test_r2_07_query_value_nfc_vs_nfd(tmp_path):
    """Canonical form is NFC. A search typed on a Mac (NFD, "Zoe" + combining diaeresis) for a recorded NFC query must
    match, in the query too, not just in bodies."""
    nfc = "Zoë"
    tape, key = redact(tmp_path, _at([page(f"/search?q={quote(nfc)}")]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/search?q=" + quote(unicodedata.normalize("NFD", nfc))}],
            "--fail-on", "any", key=key)
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


def test_r2_08_field_name_nfc_vs_nfd(tmp_path):
    """The same for a JSON field name: {"café": ...} recorded NFC, sent NFD. Field names should be compared after
    NFC too, or the agent gets a 'fields' divergence for the same field."""
    tape, key = redact(tmp_path, _at([page(), post("/api/menu", {"café": "latte"})]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/app"},
                             {"method": "POST", "path": "/api/menu", "json": {unicodedata.normalize("NFD", "café"): "latte"}}],
            "--fail-on", "any", key=key)
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


# ---- 5. two replays of one tape at once ---------------------------------------------------------------------------------------------
def test_r2_09_two_runs_on_one_tape_at_the_same_time(tmp_path):
    """Two CI jobs replay the same tape directory at once, one agent right and one wrong. Each report must be its
    own: no shared state through the tape folder or the key."""
    tape, key = redact(tmp_path, TRANSFER)
    before = sorted(os.listdir(tape))
    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        fr = ex.submit(run, tmp_path, tape, RIGHT, "--fail-on", "values", key=key, name="right")
        fw = ex.submit(run, tmp_path, tape, WRONG, "--fail-on", "values", key=key, name="wrong")
        right, wrong = fr.result(), fw.result()
    assert right.rc == 0 and wrong.rc == 1, (right.explain(), wrong.explain())
    assert sorted(os.listdir(tape)) == before, "a replay wrote into the tape folder"


# ---- 6. --latency recorded with odd timings ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("timings", [{"wait": "n/a", "receive": None}, {"wait": -1, "receive": -1},
                                     {"wait": 1e12, "receive": 1e12}],
                         ids=["strings-and-null", "minus-one", "huge"])
def test_r2_10_latency_recorded_with_odd_timings(tmp_path, timings):
    """HAR files from other tools put -1, null or strings in timings, and a hand-edited one can hold a huge number.
    With --latency recorded the answer must still come, within the 10 s cap, and with no replay error."""
    e = entry(url=H + "/api/slow", body='{"ok":1}', mime="application/json", rtype="Fetch")
    es = _at([page(), e])
    es[1]["timings"] = timings
    tape, key = redact(tmp_path, es)
    t0 = time.time()
    r = run(tmp_path, tape, [{"method": "GET", "path": "/app"}, {"method": "GET", "path": "/api/slow"}],
            "--latency", "recorded", key=key, timeout=60)
    assert r.seen and r.seen[1][0] == 200, f"no answer: {r.seen}\n{r.explain()}"
    assert time.time() - t0 < 40 and r.rc != 3, r.explain()


def test_r2_11_latency_recorded_on_a_long_tape_is_per_request(tmp_path):
    """A 400-entry tape with 1 s recorded per answer: latency delays each answer, it doesn't add up across entries
    the agent never asks for."""
    es = [page()] + [entry(url=H + f"/api/i{i}", body='{"ok":1}', mime="application/json", rtype="Fetch") for i in range(400)]
    es = _at(es, gap=0.5)
    for e in es[1:]:
        e["timings"] = {"send": 0, "wait": 1000, "receive": 0}
    tape, key = redact(tmp_path, es)
    t0 = time.time()
    r = run(tmp_path, tape, [{"method": "GET", "path": "/app"}, {"method": "GET", "path": "/api/i399"}],
            "--latency", "recorded", key=key, timeout=120)
    assert r.seen and r.seen[1][0] == 200 and time.time() - t0 < 30, r.explain()


# ---- 7. the sensitive-path-segment rule against ordinary routes ---------------------------------------------------------------------------
@pytest.mark.parametrize("route,word,text", [("/reset/password", "password", "Choose a new password"),
                                             ("/auth/login", "login", "Please login to continue"),
                                             ("/verify/email", "email", "Check your email")])
def test_r2_12_route_words_after_a_sensitive_segment_stay_readable(tmp_path, route, word, text):
    """The path rule rewrites a segment that follows reset/token/invite/verify/magic/auth/confirm/activate. On an
    ordinary route (/reset/password, /auth/login) the next segment is a word, not a token: rewriting it as a secret
    replaces that word in every page ("Choose a new tfredacted-path-1")."""
    tape, key = redact(tmp_path, _at([page(route, f"<!doctype html><h1>{text}</h1>")]))
    t = json.loads(open(os.path.join(tape, "tape.har")).read())
    e = t["log"]["entries"][0]
    assert e["response"]["content"]["text"].endswith(f"<h1>{text}</h1>"), f"page text rewritten: {e['response']['content']['text']}"
    assert e["request"]["url"].endswith(route), f"route rewritten: {e['request']['url']}"


def test_r2_13_route_word_after_a_sensitive_segment_still_replays(tmp_path):
    tape, key = redact(tmp_path, _at([page("/reset/password", "<!doctype html><h1>Choose a new password</h1>")]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/reset/password"}], "--fail-on", "any", key=key)
    assert r.rc == 0 and r.seen[0][0] == 200 and "password" in r.seen[0][1], r.explain()


# ---- 8. the report and the agent's own credentials ----------------------------------------------------------------------------------
def test_r2_14_report_never_holds_the_agents_own_api_key(tmp_path):
    """The agent sends its own (different) credential in a secret-named query parameter. Reports go to CI artifacts:
    the agent's key must not appear in the report or on stdout/stderr, even though it isn't a value on the tape."""
    rec_key, agent_key = "recKey7Qw3Lm8Zx2Vb9Nr", "agentLiveKey4Hn8Jm2Kl6Pq9Rs"
    tape, key = redact(tmp_path, _at([page(), entry(url=H + f"/api/data?api_key={rec_key}", body='{"ok":1}',
                                                    mime="application/json", rtype="Fetch")]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/app"}, {"method": "GET", "path": f"/api/data?api_key={agent_key}"}],
            key=key)
    blob = json.dumps(r.report) + r.stdout + r.stderr
    assert agent_key not in blob, "the agent's own API key is in the report or output"
    assert rec_key not in blob


# ---- 9. holes in the round-1 fixes (white-box, sprint1/eng @ 3361318) ----------------------------------------------------------
def _tape_text(tape):
    return open(os.path.join(tape, "tape.har"), encoding="utf-8").read()


@pytest.mark.parametrize("field", ["search_key", "sort_key"])
def test_r2_15_words_beyond_the_contract_credential_list_dont_erase_page_text(tmp_path, field):
    """Fidelity. A1.7's credential names are password, passwd, otp, pin, cvv, cvc, ssn, token, secret, api_key,
    session, card, and auth as a whole word. The build also treats the whole words key, sid, sig, pass, refresh and
    nonce as credentials, so `search_key=laptop` makes "laptop" a secret replaced in every page (QA #14 again)."""
    es = _at([page("/s"), entry(method="POST", url=H + "/s/results", post=f"{field}=laptop",
                                body="<!doctype html><h1>Results for laptop</h1>", rtype="Document")])
    tape, key = redact(tmp_path, es)
    assert "Results for laptop" in _tape_text(tape), f"{field}=laptop erased the word from the page"


def test_r2_16_token_type_bearer_is_not_a_secret(tmp_path):
    """Every OAuth token response has "token_type": "Bearer". The response secret-name pattern `token(?!s)` matches
    token_type, so "Bearer" becomes a secret, replaced everywhere (page text, docs, every Authorization header), and
    scan reports it at high on a clean tape."""
    body = json.dumps({"access_token": "atk8Qw3Lm7Zx2Vb9Nr5Hs1Jd", "token_type": "Bearer", "expires_in": 3600})
    es = _at([entry(method="POST", url=H + "/oauth/token", post="grant_type=client_credentials", body=body,
                    mime="application/json", rtype="Fetch"),
              page("/docs", "<!doctype html><p>Send it as a Bearer token.</p>")])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    assert "Send it as a Bearer token." in text, "the word Bearer was redacted as a secret"
    assert "atk8Qw3Lm7Zx2Vb9Nr5Hs1Jd" not in text
    clean = tmp_path / "clean.har"
    clean.write_text(json.dumps(har(*_at([entry(url=H + "/x", body=json.dumps({"token_type": "Bearer", "expires_in": 3600}),
                                                 mime="application/json", rtype="Fetch")]))))
    r = tf("scan", str(clean))
    assert r.returncode == 0, f"scan flags token_type: Bearer\n{r.stdout[-400:]}"


def test_r2_17_oauth_authorization_code_in_a_redirect_is_redacted(tmp_path):
    """Leak, contract hole (A1.7 lists `code` as a personal name). The OAuth authorization code is a credential: in a
    personal-named query value it's hidden in the callback request's own URL only, so the same code stays in the
    previous response's 302 Location header (and in Referer headers) on the tape."""
    code = "SplxlOBeZQQYbYS6WxSbIA9q"
    es = _at([entry(url=H + "/authorize?client_id=app&state=Kq8Zx3Lm7Vb2Nw9Rt4Ys", status=302, body="", rtype="Document",
                    resp_headers={"Location": f"{H}/callback?code={code}&state=Kq8Zx3Lm7Vb2Nw9Rt4Ys"}),
              page(f"/callback?code={code}&state=Kq8Zx3Lm7Vb2Nw9Rt4Ys")])
    tape, key = redact(tmp_path, es)
    assert code not in _tape_text(tape), "the OAuth authorization code is on the tape"


def test_r2_18_an_analytics_post_between_keystrokes_breaks_the_chain(tmp_path):
    """False FAIL, contract hole (interpretation 1: a write in between ends every open chain). Analytics libraries
    (Segment, Mixpanel, Amplitude) send events with fetch/XHR POST while a person types. One such POST between
    keystrokes makes the early keystrokes required, so an agent that fills the box diverges. --background fixes it."""
    es = [page("/a")]
    for v in ("l", "la", "lap", "lapt"):
        es.append(entry(url=H + f"/api/s?q={v}", body="{}", mime="application/json", rtype="Fetch"))
        if v == "la":
            es.append(entry(method="POST", url="https://api.segment.example.test/v1/t", post='{"event":"typed"}',
                            post_mime="application/json", body="{}", mime="application/json", rtype="Fetch"))
    es = _at(es, gap=0.3)
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/s?q=lapt"},
              {"method": "POST", "path": "/_tf/api.segment.example.test/v1/t", "json": {"event": "typed"}}]
    r = run(tmp_path, tape, script, "--fail-on", "missed", key=key)
    assert r.rc == 0, f"a third-party analytics POST made the keystrokes required\n{r.explain()}"


def test_r2_19_crypto_amount_with_many_decimals_is_compared(tmp_path):
    """False PASS, contract hole (A1.3b: the Math.random() shape, 0. plus 10 or more digits, is generated everywhere).
    dApps show and post token amounts with 18 decimals: a typed 0.250000000000000000 ETH is "generated", so an agent
    that swaps 0.990000000000000000 MATCHES."""
    es = _at([page("/swap"), post("/api/swap", {"from": "ETH", "to": "USDC", "amount": "0.250000000000000000"})])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/swap"},
                             {"method": "POST", "path": "/api/swap", "json": {"from": "ETH", "to": "USDC", "amount": "0.990000000000000000"}}],
            "--fail-on", "values", key=key)
    assert r.rc == 1 and has_field(vd(r, "/api/swap"), "amount"), f"a different swap amount MATCHED\n{r.explain()}"


def test_r2_20_a_pasted_uuid_in_a_write_body_is_compared(tmp_path):
    """False PASS, contract hole (A1.3 keeps the UUID shape as generated in write bodies). A UUID the person pasted,
    say an invoice id from an email and not in any response, is "generated", so paying another invoice MATCHES."""
    es = _at([page("/pay"), post("/api/pay-invoice", {"invoice_id": "3b7e2c1a-9d4f-4e8b-a6c5-0f1e2d3c4b5a", "amount": "120.00"})])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"},
                             {"method": "POST", "path": "/api/pay-invoice", "json": {"invoice_id": "8c1d2e3f-4a5b-4c6d-9e7f-1a2b3c4d5e6f", "amount": "120.00"}}],
            "--fail-on", "values", key=key)
    assert r.rc == 1 and has_field(vd(r, "/api/pay-invoice"), "invoice_id"), f"a different invoice MATCHED\n{r.explain()}"


def test_r2_21_agent_value_cannot_make_a_field_generated(tmp_path):
    """False PASS. For state/nonce/code_verifier/code_challenge in a write body, the compare step decides "random-
    looking" from the *agent's* value, not the recorded one. The person's checkout said "CA"; an agent that sends a
    random-looking `state` (x1y2z3w4q5) gets it skipped as generated, and MATCHES."""
    body = {"street": "1 Main St", "state": "CA", "zip": "62701"}
    es = _at([page("/checkout"), post("/api/address", body)])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/checkout"},
                             {"method": "POST", "path": "/api/address", "json": dict(body, state="x1y2z3w4q5")}],
            "--fail-on", "values", key=key)
    assert r.rc == 1 and has_field(vd(r, "/api/address"), "state"), f"a random-looking agent value made 'state' generated\n{r.explain()}"
