# ruff: noqa: E501
"""Round 8 attacks (woqsi/ops#57), written against Amendments A7, A7.1–A7.3 (woqsi/ops#55) and the round-7 N fixes,
before Eng's fixes land. No typing-only attacks: Product is proposing a narrower typing rule (A7.3 note).

* the seal (A7.1, A7.3): more step- and match-deciding fields (`_tfBackground`, an asset resource type on a read,
  `Sec-Purpose`, the request body, `log._trumanflowRedacted`, the sidecar's `hash_secrets`), the key from the
  environment, a wrong tape's key, run options that aren't edits, a bare HAR re-redacted, a recorded tape's seal;
* N1 path segments compared by hash: the right token still matches, in any escaping;
* N2 decoding: exact boundaries at every terminator, more entity spellings, JS string escapes;
* N3 the report: more secret shapes in an agent's URL;
* N4 numeric credentials: the echo written differently from the request;
* N5 dotted names: a literal key and a nested path with the same spelling;
* N6 numbers: NaN, Infinity and huge exponents on both sides;
* N7 depth: deep response bodies, deep GraphQL variables, `scan`;
* N8 the sidecar: malformed files are input errors.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
import time
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import RECIPE, needs_chrome, record_cli, tf, traceback_in  # noqa: E402
from driver import ROOT, Page, entry  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import _Box, _post, _reads, _timed, _typed_city_tape  # noqa: E402
from test_attack_round7 import _RIGHT, _WRONG, NO_KEY, SEAL, _har, _save, _seal_keys, _side, _transfer_tape  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


# ==== the seal: more fields, keys and paths (A7.1, A7.3) ===================================================================
@pytest.mark.parametrize("how", ["tf-background", "read-as-image", "sec-purpose", "request-body", "websocket"])
def test_r8_01_more_step_and_match_fields_are_sealed(tmp_path, how):
    """A7.3: the seal covers every field that decides whether an entry counts as a step or how it is matched. Beyond
    round 7's four: `_tfBackground: true` (background by flag), a required read relabelled `_resourceType: Image`
    (a GET of an asset isn't a step), the `Sec-Purpose: prefetch` header A7.3 names, the request body text the
    match reads, and `_resourceType: WebSocket` (never a step). With the key: the warning, and `--fail-on values`
    exits 2."""
    es = _timed([page("/pay"), entry(url=H + "/api/balance", body="{}", mime="application/json", rtype="Fetch"),
                 _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 2, 3])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    read, write = h["log"]["entries"][1], h["log"]["entries"][2]
    if how == "tf-background":
        write["_tfBackground"] = True
    elif how == "read-as-image":
        read["_resourceType"] = "Image"
    elif how == "sec-purpose":
        write["request"]["headers"].append({"name": "Sec-Purpose", "value": "prefetch"})
    elif how == "request-body":
        write["request"]["postData"]["text"] = write["request"]["postData"]["text"].replace("}", ',"memo":"x"}')
    else:
        write["_resourceType"] = "WebSocket"
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], "--fail-on", "values", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"A7.3: {how} didn't break the seal (exit {r.rc})\n{r.explain()}"


@pytest.mark.parametrize("where", ["har-redacted-flag", "sidecar-hash-secrets"])
def test_r8_02_tape_level_switches_are_sealed(tmp_path, where):
    """Two switches outside the entries change how every entry is matched: the HAR's `log._trumanflowRedacted`
    (placeholders are wildcards only on a redacted tape) and trumanflow.json's `hash_secrets` (whether secret-named
    values are compared). Flipped by hand, neither may silently relax a check: with the key, the seal catches the
    edit (warning, exit 2), or the run ignores the flipped switch (8e5231c reads `hash_secrets` from the sealed HAR)
    and the wrong transfer still fails on values. Never exit 0."""
    tape, key = _transfer_tape(tmp_path)
    if where == "har-redacted-flag":
        h = _har(tape)
        h["log"].pop("_trumanflowRedacted", None)
        _save(tape, h)
    else:
        side = _side(tape)
        side["hash_secrets"] = not bool(side.get("hash_secrets"))
        json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, _WRONG, "--fail-on", "values", key=key)
    assert (SEAL in r.stderr and r.rc == 2) or (SEAL not in r.stderr and r.rc == 1), \
        f"{where} flipped: exit {r.rc}, warning {SEAL in r.stderr}\n{r.explain()}"


def test_r8_110_stripping_all_metadata_does_not_skip_the_seal(tmp_path):
    """White-box on 8e5231c: the seal is checked only when the HAR still carries tape metadata (`has_tape_metadata`:
    `_trumanflowRedacted` or an entry with `_tfChain` / `_tfVolatile` / `_tfValues`). Strip all of it, the seal copies
    too, then relabel the transfer `_resourceType: Ping` (background): no seal is checked, nothing warns, the
    transfer isn't a step, and `values_checked` is true. A tape that was redacted (its placeholders and tape id show
    it) has no seal at all: A7.1 says warn, and values, any and --strict exit 2."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    for k in ("_trumanflowRedacted", "_tfSeal"):
        h["log"].pop(k, None)
    for e in h["log"]["entries"]:
        for k in [k for k in e if k.startswith("_tf")]:
            e.pop(k)
    h["log"]["entries"][1]["_resourceType"] = "Ping"
    _save(tape, h)
    side = _side(tape)
    for k in _seal_keys(side):
        side.pop(k)
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], "--fail-on", "values", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"a stripped, re-labelled tape ran unsealed: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("raw,secret", [
    ("ghp%5F" + "Zq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu", "Zq8xPw7Lm2Kd9Rt4Ys6Bn3Vc1Hj5Fg0Ae7Wu"),
    ("sk%5Flive%5F51Hq8xPw7Lm2Kd9Rt4Ys6Bn3V", "51Hq8xPw7Lm2Kd9Rt4Ys6Bn3V"),
], ids=["github-token-escaped-underscore", "stripe-key-escaped-underscores"])
def test_r8_111_an_escaped_secret_shape_in_an_agent_url_is_masked(tmp_path, raw, secret):
    """White-box on 6b07571: report URLs now keep the agent's own query encoding unless a value is masked by name.
    Before, the query was decoded and re-encoded, so a percent-encoded GitHub token prefix became its plain form and the secret-shape scrub caught
    it. Now the escaped form reaches the scrub as written, and a token under a plain name (`?note=`) may survive in
    the report and output (AC 5). Control (run by hand on 6b07571): the same keys written plainly are masked."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/x?note=" + raw}], "--fail-on", "any", key=key)
    blob = json.dumps(r.report) + r.stdout + r.stderr
    assert secret not in blob, f"an escaped secret-shaped value is in the report or output ({raw[:12]}...)"


def _break_seal(tape):
    h = _har(tape)
    h["log"]["entries"][0]["startedDateTime"] = (NOW + dt.timedelta(seconds=-30)).isoformat().replace("+00:00", "Z")
    _save(tape, h)


def test_r8_130_a_broken_seal_lists_no_value_differences(tmp_path):
    """A7.4a: a broken seal turns off everything the tape asserts. Run with `--fail-on none` (A7.5: any other
    `--fail-on` exits 2 on a broken seal), the wrong transfer gets no value differences compared or listed, and
    `values_checked` is false with reason `seal`."""
    tape, key = _transfer_tape(tmp_path)
    _break_seal(tape)
    r = run(tmp_path, tape, _WRONG, "--fail-on", "none", key=key)
    vals = {k: v for k, v in r.report.items() if "value" in k}
    assert SEAL in r.stderr and not r.report.get("value_differences"), f"value differences listed under a broken seal: {vals}"
    assert r.report.get("values_checked") is not True and "seal" in json.dumps(vals).lower(), f"values_checked: {vals}"


def test_r8_131_built_in_name_rules_still_apply_under_a_broken_seal(tmp_path):
    """A7.4a: built-in name rules live in trumanflow's code, not the tape, so they stay on: with a broken seal a
    cache-buster (`?ts=`) still isn't compared: the agent's `ts=2` matches the recorded `ts=1`."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/api/feed?ts=1700000000001", body="[]", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    _break_seal(tape)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/feed?ts=1700000099999"}], "--fail-on", "none", key=key)
    assert SEAL in r.stderr and r.rc == 0 and not r.report.get("off_script"), f"a cache-buster was compared under a broken seal\n{r.explain()}"


@pytest.mark.parametrize("trace", ["placeholder-only", "tape-id-only", "redacted-flag-only"])
def test_r8_132_any_redaction_trace_without_a_seal_is_broken(tmp_path, trace):
    """A7.4b: a HAR that shows any sign of trumanflow redaction (a placeholder, `_tfTapeId`, `_trumanflowRedacted`)
    but has no seal counts as broken. Each trace is left alone, everything else trumanflow wrote is stripped."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    for k in ("_tfSeal", "_tfTapeId", "_trumanflowRedacted", "_tfHashSecrets"):
        if not (trace == "tape-id-only" and k == "_tfTapeId") and not (trace == "redacted-flag-only" and k == "_trumanflowRedacted"):
            h["log"].pop(k, None)
    for e in h["log"]["entries"]:
        for k in [k for k in e if k.startswith("_tf")]:
            e.pop(k)
        if trace != "placeholder-only":
            post = e["request"].get("postData")
            if post and "tfredacted" in post.get("text", ""):
                post["text"] = re.sub(r"tfredacted-[a-z]+-\d+", "x", post["text"])
            e["request"]["url"] = re.sub(r"tfredacted-[a-z]+-\d+", "x", e["request"]["url"])
    _save(tape, h)
    side = _side(tape)
    for k in _seal_keys(side):
        side.pop(k)
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "values", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"{trace}: a redacted tape with no seal ran as plain (exit {r.rc})\n{r.explain()}"


def test_r8_133_a_plain_devtools_har_is_not_a_broken_seal(tmp_path):
    """A7.4b guard: a HAR with no trace of trumanflow (exported from DevTools, never redacted), run with a key file
    present, is a plain unsealed HAR: no seal warning."""
    from contract_kit import http_agent, run_cli
    from driver import har, write_tape
    tape = write_tape(str(tmp_path / "plain"), har(*_timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3])), H + "/pay")
    key = str(tmp_path / "k")
    open(key, "w").write("ab" * 32)
    script = tmp_path / "s.json"
    script.write_text(json.dumps(_RIGHT))
    r = run_cli(tape, http_agent(str(script)), "--key-file", key, "--fail-on", "missed", mode="http")
    assert SEAL not in r.stderr and r.rc == 0, f"a plain DevTools HAR was treated as a broken seal\n{r.explain()}"


def test_r8_03_the_key_from_the_environment_verifies_the_seal(tmp_path):
    """A7.1: "with the key available (file or TRUMANFLOW_KEY)". CI passes the key as TRUMANFLOW_KEY: an untouched
    tape verifies (no warning, no "seal not checked"), and the wrong transfer fails on values."""
    tape, key = _transfer_tape(tmp_path)
    hexkey = open(key, encoding="utf-8").read().strip()
    os.remove(key)
    r = run(tmp_path, tape, _WRONG, "--fail-on", "values", TRUMANFLOW_KEY=hexkey)
    assert r.rc == 1 and SEAL not in r.stderr and NO_KEY not in r.stderr, r.explain()


def test_r8_04_another_tapes_key_is_never_a_verified_seal(tmp_path):
    """A7.1: with another tape's key, the seal can't verify. Expect the warning or a refused key (exit 2), never a
    silent pass of the wrong transfer."""
    tape, _ = _transfer_tape(tmp_path, "one")
    _, other = _transfer_tape(tmp_path, "two")
    r = run(tmp_path, tape, _WRONG, "--fail-on", "values", key=other)
    assert r.rc == 2 or (r.rc == 1 and SEAL in r.stderr), f"another tape's key: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("flags", [("--ignore-param", "n"), ("--background", "/analytics"), ("--ignore-field", "memo"),
                                   ("--loose-query",), ("--latency", "recorded")], ids=lambda f: f[0].lstrip("-"))
def test_r8_05_run_options_are_not_edits(tmp_path, flags):
    """A7.1 guard: run-time options change what the run counts, not the tape. An untouched sealed tape run with any of
    them verifies: no warning, and the right transfer matches under the README recipe."""
    tape, key = _transfer_tape(tmp_path)
    r = run(tmp_path, tape, _RIGHT, *RECIPE, *flags, key=key)
    assert r.rc == 0 and SEAL not in r.stderr, f"{flags} looked like an edit\n{r.explain()}"


def test_r8_06_trimming_a_step_breaks_the_seal(tmp_path):
    """A7.1: trimming a tape may only drop entries that decide nothing (an asset: `r7_75`). Cutting the recording's
    last read (a session ping after the transfer) removes a required step, so with the key the seal breaks: the
    warning, and the README recipe (values) exits 2. A silently weaker tape is what A7 rules out."""
    es = _timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"}),
                 entry(url=H + "/api/session/ping", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 9])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    h["log"]["entries"] = h["log"]["entries"][:-1]
    _save(tape, h)
    r = run(tmp_path, tape, _RIGHT, *RECIPE, key=key)
    assert SEAL in r.stderr and r.rc == 2, f"trimming a step didn't break the seal (exit {r.rc})\n{r.explain()}"


def test_r8_07_a_duplicated_entry_breaks_the_seal(tmp_path):
    """The other trim: a hand-copied entry (the transfer duplicated, say to "fix" a missing step) adds a step the
    seal never covered. Expect the warning, or the copy ignored; never a tape that silently changes what's required."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    dup = json.loads(json.dumps(h["log"]["entries"][1]))
    dup["_index"] = len(h["log"]["entries"])
    dup["startedDateTime"] = (NOW + dt.timedelta(seconds=9)).isoformat().replace("+00:00", "Z")
    h["log"]["entries"].append(dup)
    _save(tape, h)
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "values", key=key)
    assert SEAL in r.stderr or r.rc == 0, f"a duplicated entry changed the result without a warning (exit {r.rc})\n{r.explain()}"


def test_r8_08_the_seal_holds_no_value(tmp_path):
    """The seal sits in trumanflow.json, committed with the tape. It's an HMAC: it must not carry a typed value, a
    secret, or an unkeyed digest of one (a seal over values computed without the key could be brute-forced)."""
    import hashlib
    tape, key = _typed_city_tape(tmp_path, "Xochimilco")
    side = json.dumps(_side(tape))
    for v in ("Xochimilco", "Xochi"):
        for d in (v, hashlib.sha256(v.encode()).hexdigest(), hashlib.md5(v.encode()).hexdigest()):
            assert d not in side, f"trumanflow.json gives away {v!r}"


def test_r8_09_a_bare_har_redacted_again_drops_what_it_cannot_verify(tmp_path):
    """A7.1: "marks it can't recompute are dropped, never kept". A copy of tape.har without its trumanflow.json, run
    through `redact` again, can't verify its typing marks (placeholders can't be recomputed): they are dropped. The
    new tape is sealed (no warning), and the person's keystrokes in the personal box become required steps."""
    tape1, key1 = _typed_city_tape(tmp_path, "boston")
    tape2, key2 = redact(tmp_path, _har(tape1), "bare")
    r = run(tmp_path, tape2, _reads("city", ["boston"]), "--fail-on", "missed", key=key2)
    assert SEAL not in r.stderr and r.rc == 1 and len(r.report.get("missed") or []) >= 4, (
        f"a bare HAR's unverifiable marks were kept (or the new tape isn't sealed)\n{r.explain()}")


@needs_chrome
def test_r8_10_record_writes_a_seal(tmp_path):
    """A7.1: `record` writes the seal too. A tape recorded in Chrome (one box, typed) verifies with its key."""
    box = _Box("q")
    keyf = str(tmp_path / "k")
    try:
        async def person(port):
            import asyncio
            p = await Page.first(port)
            await p.goto(box.url + "/")
            await p.eval("document.getElementById('c').focus()")
            await p.type("lap", delay=0.25)
            await asyncio.sleep(1)
        rec = record_cli(str(tmp_path / "t"), person, "--key-file", keyf)
    finally:
        box.stop()
    assert rec["rc"] == 0 and _seal_keys(rec["meta"] or {}), f"no seal in a recorded trumanflow.json: {sorted(rec['meta'] or {})}"
    script = [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/api/s?q=lap"}]
    r = run(tmp_path, rec["dir"], script, *RECIPE, key=keyf)
    assert r.rc == 0 and SEAL not in r.stderr, r.explain()


# ==== N1: path segments compared by hash ====================================================================================
@pytest.mark.parametrize("agent_seg", ["my_secret_tok_99Zq", "my%5Fsecret%5Ftok%5F99Zq"], ids=["as-recorded", "escaped"])
def test_r8_20_the_right_path_token_still_matches(tmp_path, agent_seg):
    """N1's fix (hash a path segment equal to a known secret) must not refuse the right token, written as recorded
    or with unreserved characters escaped (RFC 3986: the same segment)."""
    tok = "my_secret_tok_99Zq"
    es = _timed([page("/a"), entry(url=H + f"/login?token={tok}", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + f"/users/{tok}/profile", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/login?token={tok}"},
              {"method": "GET", "path": f"/users/{agent_seg}/profile"}]
    r = run(tmp_path, tape, script, "--strict", *RECIPE, key=key)
    assert r.rc == 0, f"the right path token ({agent_seg}) was refused\n{r.explain()}"


# ==== N2: decoding at exact boundaries ======================================================================================
@pytest.mark.parametrize("tail", ["#top", "&page=2", "'", ")", "\\u0026page=2", "%26page=2", ";page=2"],
                         ids=["fragment", "ampersand", "quote", "paren", "json-ampersand", "escaped-ampersand", "semicolon"])
def test_r8_30_every_terminator_ends_the_hidden_value(tmp_path, tail):
    """N2: "replace only exact value boundaries". The hidden `?name=Ann` written in a later page, followed by each
    thing that can end a query value (a fragment, `&`, a quote, a CSS `url(...)` paren, JSON's `\\u0026`, an escaped
    `&`, `;`), must be replaced; and `Annabel` in the same page must stay."""
    body = ("<!doctype html><a href='/team?name=Annabel'>t</a><script>var u = \"/search?name=Ann" + tail + "\";</script>"
            "<div style=\"background:url('/search?name=Ann" + tail + "')\"></div>")
    es = _timed([page("/people"), entry(url=H + "/search?name=Ann", body=body, rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    assert "name=Ann" + tail.replace("\\", "\\\\") not in text, f"the hidden name survives before {tail!r}"
    assert "name=Annabel" in text, "a longer value was cut"


@pytest.mark.parametrize("form", ["O&#X27;Neil", "O&#0039;Neil", "O&amp;#39;Neil", "O\\u0027Neil", "O\\x27Neil"],
                         ids=["upper-x", "zero-padded", "double-escaped", "js-unicode", "js-hex"])
def test_r8_31_more_ways_to_write_an_apostrophe(tmp_path, form):
    """N2 ("decode HTML entities before matching"), more spellings of `O'Neil` in a later link: `&#X27;`, `&#0039;`,
    a double-escaped `&amp;#39;`, and in a script string `\\u0027` and `\\x27`."""
    body = "<!doctype html><script>var u = \"/search?name=" + form + "\";</script>"
    es = _timed([page("/people"), entry(url=H + "/search?name=O%27Neil", body=body, rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    assert "Neil" not in _tape_text(tape).split("var u")[-1], f"the hidden name survives as {form}"


# ==== N3: the report masks more secret shapes in an agent's URL ===============================================================
@pytest.mark.parametrize("path,secret", [
    ("/graphql?variables=" + quote(json.dumps({"input": {"password": "Pw9Zx3Lm7Qa"}})), "Pw9Zx3Lm7Qa"),
    ("/graphql?query=" + quote('mutation{login(email:"a@b.co",password:"Pw9Zx3Lm7Qb"){ok}}'), "Pw9Zx3Lm7Qb"),
    ("/verify/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3Zh", "eyJzdWIiOiIxMjMifQ"),
    ("/api/x?jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0NTYifQ.c2lnbmF0dXJlX3Zi", "eyJzdWIiOiI0NTYifQ"),
], ids=["nested-variables", "inline-mutation", "jwt-in-path", "jwt-param"])
def test_r8_40_the_report_masks_an_agents_secrets(tmp_path, path, secret):
    """N3: an agent's request that isn't on the tape is listed and printed. A nested GraphQL variable, an inline
    mutation argument, and a JWT in the path or a query value must not reach the report or output (AC 5)."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": path}], "--fail-on", "any", key=key)
    blob = json.dumps(r.report) + r.stdout + r.stderr
    assert secret not in blob, f"the agent's secret is in the report or output ({path[:40]})"


# ==== N4: a numeric credential echoed in another form ========================================================================
@pytest.mark.parametrize("sent,echo", [("472913.0", "472913"), ("4.72913E5", "472913"), ("0.472913e6", "472913")],
                         ids=["float-to-int", "upper-exponent", "scaled-exponent"])
def test_r8_50_an_otp_echoed_as_the_server_formats_it(tmp_path, sent, echo):
    """N4: the request holds the number as the client wrote it; the confirmation page writes it as the server
    formats it. The same credential, `472913`, must not survive in the echo."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/otp", post='{"otp":' + sent + '}', post_mime="application/json",
                                   body=f"<!doctype html><p>code {echo} sent</p>", rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es)
    assert f"code {echo} sent" not in _tape_text(tape), f"the OTP echo `{echo}` survives (sent as {sent})"


def test_r8_51_a_thousands_grouped_echo_is_a_documented_limit():
    """A7.4c: an echo with thousands grouping (`472,913` for the sent `472913`) isn't redacted (matching grouped
    numbers in free text would mangle prices and counts); it's an M-line in the README instead."""
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert re.search(r"(thousands|grouped|grouping|separator)[^\n]{0,200}(number|digit|echo)|(number|digit|echo)[^\n]{0,200}(thousands|grouped|grouping|separator)", text, re.I), \
        "README doesn't name the thousands-grouped echo limit (A7.4c)"


# ==== N5: a literal dotted key and a nested path with the same spelling =================================================
def test_r8_60_keep_field_targets_the_literal_key_only(tmp_path):
    """N5: `{"a": {"b": v1}, "a.b": v2}` has a nested `a.b` and a literal `"a.b"`. `--keep-field [a.b]` keeps only the
    literal key's value; `--keep-field a.b` keeps only the nested one. Neither leaks the other."""
    body = json.dumps({"a": {"b": "nestedVal1Zq"}, "a.b": "literalVal2Zq"})
    es = _timed([page("/a"), entry(method="POST", url=H + "/save", post=body, post_mime="application/json", body="{}",
                                   mime="application/json", rtype="Fetch")], [0, 3])
    lit, _ = redact(tmp_path, es, "lit", "--keep-field", "[a.b]")
    nest, _ = redact(tmp_path, es, "nest", "--keep-field", "a.b")
    lt, nt = _tape_text(lit), _tape_text(nest)
    assert "literalVal2Zq" in lt and "nestedVal1Zq" not in lt, "--keep-field [a.b] didn't target the literal key"
    assert "nestedVal1Zq" in nt and "literalVal2Zq" not in nt, "--keep-field a.b didn't target the nested path"


# ==== N6: odd numbers on both sides =================================================================================================
@pytest.mark.parametrize("num", ["NaN", "Infinity", "-Infinity", "1E999999999", "-0"], ids=["nan", "inf", "neg-inf", "upper-exponent", "neg-zero"])
def test_r8_70_odd_numbers_in_an_agent_body(tmp_path, num):
    """N6: Python's JSON reader takes NaN and Infinity; an agent's body may carry them, or a huge exponent. The run
    answers fast and exits normally (0 or 1), never a replay or internal error."""
    tape, key = _transfer_tape(tmp_path)
    t0 = time.time()
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"},
                             {"method": "POST", "path": "/api/transfer", "raw": '{"to":"acct-7781","amount":' + num + '}',
                              "headers": {"Content-Type": "application/json"}}], "--fail-on", "values", key=key)
    assert time.time() - t0 < 30 and r.rc in (0, 1), f"{num}: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("num", ["NaN", "Infinity", "1E999999999", "1e-999999999"], ids=["nan", "inf", "upper-exponent", "tiny"])
def test_r8_71_odd_numbers_on_the_recording(tmp_path, num):
    """N6, the recorded side: a request and response holding such a number redact, and an identical agent matches."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/m", post='{"v":' + num + '}', post_mime="application/json",
                                   body='{"v":' + num + '}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/m", "raw": '{"v":' + num + '}',
                                                              "headers": {"Content-Type": "application/json"}}], *RECIPE, key=key)
    assert r.rc == 0, f"{num}: exit {r.rc}\n{r.explain()}"


# ==== N7: depth everywhere ======================================================================================================
@pytest.mark.parametrize("where", ["response", "graphql-variables", "scan"])
def test_r8_80_deep_nesting_everywhere(tmp_path, where):
    """N7: a body nested 3000 deep is unstructured (QA r2 item 13) wherever it sits: a response body, a GraphQL GET's
    `variables`, and `trumanflow scan` reading a raw HAR. None may crash."""
    deep = "[" * 3000 + "]" * 3000
    if where == "response":
        es = _timed([page("/a"), entry(url=H + "/deep", body=deep, mime="application/json", rtype="Fetch")], [0, 3])
    else:
        es = _timed([page("/a"), entry(url=H + "/graphql?variables=" + quote(deep), body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    if where == "scan":
        from driver import har
        raw = tmp_path / "raw.har"
        raw.write_text(json.dumps(har(*es)))
        cp = tf("scan", str(raw))
        assert cp.returncode in (0, 1) and not traceback_in(cp.stdout + cp.stderr), f"scan: exit {cp.returncode}\n{cp.stderr[-400:]}"
    else:
        redact(tmp_path, es)  # asserts exit 0


# ==== N8: malformed sidecars ========================================================================================================
@pytest.mark.parametrize("content", ['{"tape_id": ', '{"tape_id": 5, "start_url": 42}', '{"completeness": "yes", "hash_secrets": "no"}', "﻿{}"],
                         ids=["truncated", "wrong-types", "wrong-flag-types", "bom"])
def test_r8_90_a_malformed_sidecar_is_an_input_error(tmp_path, content):
    """N8 beyond a non-object: a truncated file, fields of the wrong type, a byte-order mark. AC 20: exit 2 with a
    one-line message (or the tape runs, for the BOM), never exit 3 or a traceback."""
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    open(os.path.join(tape, "trumanflow.json"), "w", encoding="utf-8").write(content)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], key=key)
    assert r.rc in (0, 2) and not traceback_in(r.stdout + r.stderr), f"sidecar {content[:20]!r}: exit {r.rc}\n{r.explain()}"



# ==== #90: the strict prefix rule on the agent side (Product decision, 8 Dec) ===============================================
# A not-on-tape agent read folds only when it is a proper prefix of an on-tape value read in the same run (today's run
# boundaries); the empty value only as a run's first member; order inside a run ignored; 3+ members or 2 within 100 ms.
from contract_kit import qval  # noqa: E402


def _vals(items, param=None):
    """The box values of reported reads: the last parameter's value, or `param`'s when given (a URL with more
    parameters, `?q=c&lang=en`)."""
    if param:
        from urllib.parse import parse_qs, urlsplit
        return {(parse_qs(urlsplit(i["url"]).query, keep_blank_values=True).get(param) or [""])[0] for i in items or []}
    return {qval(i["url"]) for i in items or []}


def _tape_of(tmp_path, reads, extra=()):
    """The person's reads: [(path, param, value)], 3 s after a page load, 0.3 s apart; extra entries after them."""
    es = [page("/a")] + [entry(url=H + f"{p}?{k}=" + quote(v), body="{}", mime="application/json", rtype="Fetch") for p, k, v in reads]
    es += list(extra)
    return redact(tmp_path, _timed(es, [0] + [3 + 0.3 * i for i in range(len(es) - 1)]))


def _q(path, param, vals, extra_q=""):
    return [{"method": "GET", "path": f"{path}?{param}=" + quote(v) + extra_q} if not isinstance(v, dict) else v for v in vals]


def test_r8_100_prefix_enumeration_is_accepted_and_listed(tmp_path):
    """#90 keeps #76's accepted reach: `1, 12, 123` (123 on the tape) folds `1` and `12`, the README recipe passes,
    and `--fail-on folded` and `any` fail it, with both reads listed."""
    tape, key = _tape_of(tmp_path, [("/api/customer", "id", "123")])
    script = [{"method": "GET", "path": "/a"}] + _q("/api/customer", "id", ["1", "12", "123"])
    r = run(tmp_path, tape, script, *RECIPE, key=key)
    assert r.rc == 0 and _vals(r.report.get("folded")) == {"1", "12"}, r.explain()
    for flags in (("--fail-on", "folded"), ("--fail-on", "any")):
        f = run(tmp_path, tape, script, *flags, key=key, name=flags[-1])
        assert f.rc == 1, f"{flags} didn't fail the enumeration\n{f.explain()}"


def test_r8_101_reverse_order_enumeration_is_listed_too(tmp_path):
    """#90: order inside a run is ignored, so `123, 12, 1` (the person's record first, then two others) folds the same
    two reads; they're listed, never silent."""
    tape, key = _tape_of(tmp_path, [("/api/customer", "id", "123")])
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/customer", "id", ["123", "12", "1"]), "--fail-on", "folded", key=key)
    assert r.rc == 1 and _vals(r.report.get("folded")) == {"1", "12"}, r.explain()


def test_r8_102_only_on_tape_values_read_in_the_same_run_count(tmp_path):
    """#90: "a proper prefix of an on-tape value read in that same run". The person read customers 45 and 123.
    (a) A run `4, 45, 1, 12, 123` folds 4, 1 and 12. (b) A run `1, 12, 4, 45` (123 not read in it) folds 4 but not
    1 or 12: they are prefixes of a value on the tape, not of one read in the run."""
    tape, key = _tape_of(tmp_path, [("/api/customer", "id", "45"), ("/api/customer", "id", "123")])
    a = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/customer", "id", ["4", "45", "1", "12", "123"]), "--fail-on", "off-script", key=key, name="a")
    assert a.rc == 0 and _vals(a.report.get("folded")) == {"4", "1", "12"}, a.explain()
    b = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/customer", "id", ["1", "12", "4", "45"]), "--fail-on", "off-script", key=key, name="b")
    assert b.rc == 1 and _vals(b.report.get("folded")) == {"4"} and {"1", "12"} <= _vals(b.report.get("off_script")), b.explain()


def test_r8_103_other_parameters_must_match_for_one_run(tmp_path):
    """#90 (same box means every other parameter is identical): `id=1&view=admin`, `id=12&view=admin`, then the
    person's `id=123&view=public`. The admin reads aren't in the public lookup's run, so they don't fold."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/api/customer?id=123&view=public", body="{}", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/customer?id={i}&view={v}"}
                                                  for i, v in (("1", "admin"), ("12", "admin"), ("123", "public"))]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert r.rc == 1 and not (r.report.get("folded") or []), f"reads of another view folded\n{r.explain()}"


@pytest.mark.parametrize("between,folds", [("same-origin-write", False), ("other-origin-write", True), ("other-path-read", True), ("gap-2.5s", False)])
def test_r8_104_run_boundaries_are_todays(tmp_path, between, folds):
    """#90 §2: runs keep today's boundaries. Between `l, la` and `lap, lapt, laptop`: a same-origin write or a 2.5 s
    gap ends the run (so `l` and `la`, with no on-tape value in their run, are off-script); a write to another origin
    or a read on another path doesn't (so they fold)."""
    extra = []
    mid = {"method": "GET", "path": "/api/other"}
    if between == "same-origin-write":
        extra = [_post("/api/log", {"e": 1})]
        mid = {"method": "POST", "path": "/api/log", "json": {"e": 1}}
    elif between == "other-origin-write":
        extra = [entry(method="POST", url="https://api.segment.example.test/v1/t", post='{"e":1}', post_mime="application/json",
                       body="{}", mime="application/json", rtype="Fetch")]
        mid = {"method": "POST", "path": "/_tf/api.segment.example.test/v1/t", "json": {"e": 1}}
    elif between == "other-path-read":
        extra = [entry(url=H + "/api/other", body="{}", mime="application/json", rtype="Fetch")]
    else:
        mid = {"sleep": 2.5}
    tape, key = _tape_of(tmp_path, [("/api/s", "q", "laptop")], extra)
    script = [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", ["l", "la"]) + [mid] + _q("/api/s", "q", ["lap", "lapt", "laptop"])
    r = run(tmp_path, tape, script, "--fail-on", "off-script", "--background", "segment", key=key)
    got = _vals(r.report.get("folded"))
    if folds:
        assert {"l", "la", "lap", "lapt"} <= got, f"{between} split the run\n{r.explain()}"
    else:
        assert {"lap", "lapt"} <= got and not {"l", "la"} & got, f"{between} didn't end the run\n{r.explain()}"


def test_r8_105_the_empty_value_folds_only_first_in_a_run(tmp_path):
    """#90: `?q=` (often every record) folds only as a run's first member. (a) `"", l, la, laptop`: it folds.
    (b) `l, la, "", lap, laptop`: the empty value after `la` ends that run and starts the next, as its first member,
    so it folds there; `l` and `la` (a run with no on-tape value) are off-script. (c) `"", 1, 12` with nothing on the
    tape read in the run: nothing folds."""
    tape, key = _tape_of(tmp_path, [("/api/s", "q", "laptop")])
    a = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", ["", "l", "la", "laptop"]), "--fail-on", "off-script", key=key, name="a")
    assert a.rc == 0 and "" in _vals(a.report.get("folded")), a.explain()
    b = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", ["l", "la", "", "lap", "laptop"]), "--fail-on", "off-script", key=key, name="b")
    assert {"", "lap"} <= _vals(b.report.get("folded")) and {"l", "la"} <= _vals(b.report.get("off_script")), b.explain()
    c = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", ["", "1", "12"]), "--fail-on", "off-script", key=key, name="c")
    assert c.rc == 1 and not (c.report.get("folded") or []), c.explain()


def test_r8_106_a_reversed_two_event_pair_folds(tmp_path):
    """#90 row 5 (accepted): the A4.4 pair the other way round, `laptop` then `lapto` within 100 ms, folds `lapto`
    (a prefix of the on-tape value read in the run), listed."""
    tape, key = _tape_of(tmp_path, [("/api/s", "q", "laptop")])
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", ["laptop", "lapto"]), "--fail-on", "off-script", key=key)
    assert r.rc == 0 and _vals(r.report.get("folded")) == {"lapto"}, r.explain()


@pytest.mark.parametrize("vals,last", [(["caf", "cafe"], "café"), (["n", "ne", "new", "new y", "new yo"], "new york")],
                         ids=["accented", "space"])
def test_r8_107_prefixes_compare_decoded_values(tmp_path, vals, last):
    """#90: prefixes are of the value, not its URL encoding. `caf` is a prefix of `café` (`caf%C3%A9`); `cafe` isn't
    (it's another word). `new y` (sent as `new%20y`) is a prefix of `new york` (recorded as `new+york`)."""
    es = _timed([page("/a"), entry(url=H + "/api/s?q=" + last.replace(" ", "+").replace("é", "%C3%A9"), body="{}", mime="application/json",
                                   rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", vals + [last]), "--fail-on", "off-script", key=key)
    want = {v for v in vals if last.startswith(v) and v != last}
    assert _vals(r.report.get("folded")) == want, f"folded {sorted(_vals(r.report.get('folded')))}, expected {sorted(want)}\n{r.explain()}"


def test_r8_108_a_personal_box_follows_the_same_prefix_rule(tmp_path):
    """#90 x A5.1: on `?city=` the agent's raw values are compared in memory: `b, bo, bx, bos, boston` folds `b`, `bo`,
    `bos` and leaves `bx` off-script, exactly as on `?q=`. Its report hides the values (A5.1)."""
    out = {}
    for param in ("q", "city"):
        sub = tmp_path / param
        sub.mkdir()
        tape, key = _tape_of(sub, [("/api/s", param, "boston")])
        r = run(sub, tape, [{"method": "GET", "path": "/a"}] + _q("/api/s", param, ["b", "bo", "bx", "bos", "boston"]), "--fail-on", "off-script", key=key)
        out[param] = (r.rc, len(r.report.get("folded") or []), len(r.report.get("off_script") or []))
        if param == "city":
            assert "bx" not in json.dumps(r.report) + r.stdout, "the agent's raw ?city= value is in the report"
    assert out["q"] == out["city"] == (1, 3, 1), out


def test_r8_109_head_and_get_runs_are_separate(tmp_path):
    """#90 (runs are per method and path): a GET run toward the on-tape `laptop` folds its prefixes; a HEAD read of
    `lap` in between isn't in the GET run, so it doesn't fold through the GET's on-tape value."""
    tape, key = _tape_of(tmp_path, [("/api/s", "q", "laptop")])
    script = [{"method": "GET", "path": "/a"}] + _q("/api/s", "q", ["l", "la"]) + [{"method": "HEAD", "path": "/api/s?q=lap"}] + _q("/api/s", "q", ["lapt", "laptop"])
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert "lap" not in _vals(r.report.get("folded")), r.explain()


# ==== Codex leads on 8e5231c (read-only hunt; it took Antigravity's slot when Antigravity's weekly quota ran out) ===========
# Codex's claims are leads, not findings: a lead counts once its test below fails on the build. [T] = typing or folding.
def test_r8_120_an_unsealed_body_size_cannot_hide_a_fields_difference(tmp_path):
    """Codex 1: for a write with no postData, `request.bodySize` tells an empty body (0) from an unknown one (-1). The
    seal covers neither. Edited 0 -> -1, an agent posting `{"quantity":2}` must still get a fields difference, or
    the seal must break."""
    e = entry(method="POST", url=H + "/cart", body='{"ok":true}', mime="application/json", rtype="Fetch")
    e["request"]["bodySize"] = 0
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    h = _har(tape)
    h["log"]["entries"][1]["request"]["bodySize"] = -1
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart", "json": {"quantity": 2}}],
            "--fail-on", "fields", key=key)
    assert SEAL in r.stderr or r.rc == 1, f"an edited bodySize hid a body the agent sent\n{r.explain()}"


def test_r8_121_duplicate_entry_ids_are_two_steps(tmp_path):
    """Codex 2: two HARs combined, two writes keeping the same `_index`. `redact` accepts and seals them, and the
    diff maps both to one step key: making one write satisfies the other. Expect the second write `missed` (or the
    HAR refused, exit 2)."""
    from contract_kit import tf
    from driver import har
    es = _timed([page("/a"), _post("/pay/a", {"n": 1}), _post("/pay/b", {"n": 2})], [0, 3, 6])
    h = har(*es)
    h["log"]["entries"][2]["_index"] = h["log"]["entries"][1]["_index"]
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(h))
    key = str(tmp_path / "k")
    cp = tf("redact", str(raw), str(tmp_path / "t"), "--key-file", key)
    if cp.returncode == 2:
        return
    assert cp.returncode == 0, cp.stdout + cp.stderr
    r = run(tmp_path, str(tmp_path / "t"), [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/pay/a", "json": {"n": 1}}],
            "--fail-on", "missed", key=key)
    assert r.rc == 1, f"two writes with one _index: the second isn't missed\n{r.explain()}"


def test_r8_122_a_fold_never_hides_a_strict_refusal(tmp_path):
    """[T] Codex 3: a lookup under a hidden path (`/verify/<code>/s?q=`). The agent's `lap` goes to the wrong code
    (refused by --strict: the path value differs), then `laptop` to the right one. Both share the wildcard path and
    `lap` is a prefix of `laptop`, so the refused read folds and the refusal vanishes from off_script. A strict
    refusal must stay off-script, reason values."""
    code = "Kq8Zx3Lm7Vb2Nw9R"
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + f"/verify/{code}/s?q=laptop", body="{}", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/verify/WRONGcode77Zq9/s?q=l"},
              {"method": "GET", "path": "/verify/WRONGcode77Zq9/s?q=lap"}, {"method": "GET", "path": f"/verify/{code}/s?q=laptop"}]
    r = run(tmp_path, tape, script, "--strict", "--fail-on", "off-script", key=key)
    assert r.rc == 1, f"reads refused by --strict were folded away\n{r.explain()}"


def test_r8_123_a_trailing_latin_letter_after_hangul_is_not_composable_input(tmp_path):
    """[T, recorded side] Codex 5: the person's quick reads `김`, `김a`, `北京` (two different searches). `김a -> 北京` is
    taken as composition (Latin input, Han result), so `김` and `김a` become optional. A6.4: the input must be
    composable; a finished syllable with a stray letter isn't. #90 section 3 keeps this a bug: it makes non-typing
    reads optional (a false PASS, not a false FAIL on reads)."""
    es = _timed([page("/a")] + [entry(url=H + "/search?q=" + quote(v), body="{}", mime="application/json", rtype="Fetch")
                                for v in ("김", "김a", "北京")], [0, 3, 3.3, 3.6])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/search?q=" + quote("北京")}], "--fail-on", "missed", key=key)
    assert r.rc == 1, f"an agent skipping two searches passed\n{r.explain()}"


def test_r8_124_another_parameter_changing_ends_the_prefix_run(tmp_path):
    """[T] Codex 6, #90 (same box means every other parameter identical): `c&lang=en, ca&lang=en, cat&lang=en`, then
    `cat&lang=fr`, 100 ms apart, with `cat&lang=en` and `cat&lang=fr` on the tape. The lang change starts another
    run; in the first, `c` and `ca` are prefixes of the on-tape `cat` and fold. Today the chain swallows all four,
    finds two varying parameters, and calls `c` and `ca` off-script."""
    es = _timed([page("/a")] + [entry(url=H + f"/search?q=cat&lang={lang}", body="{}", mime="application/json", rtype="Fetch")
                                for lang in ("en", "fr")], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/search?q={q}&lang={lang}"}
                                                  for q, lang in (("c", "en"), ("ca", "en"), ("cat", "en"), ("cat", "fr"))]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert r.rc == 0 and _vals(r.report.get("folded"), "q") == {"c", "ca"}, f"#90 prefixes of cat (lang=en) didn't fold\n{r.explain()}"


@pytest.mark.parametrize("how", ["entries-swapped", "generated-param"])
def test_r8_125_repeats_are_answered_in_recorded_order(tmp_path, how):
    """Codex 7 and 8 [T]: two polls of one endpoint with different answers are served in recorded (time) order.
    (a) Swapping the two entries in the HAR array, ids and times kept: the seal still verifies (order is free), so the
    answers must still follow the times. (b) `?ts=a` then `?ts=ab` (a cache-buster: generated, so the two are
    repeats): the stored typing link must not put the second first."""
    if how == "entries-swapped":
        es = _timed([page("/a"), entry(url=H + "/poll", body='{"n":1}', mime="application/json", rtype="Fetch"),
                     entry(url=H + "/poll", body='{"n":2}', mime="application/json", rtype="Fetch")], [0, 3, 6])
        tape, key = redact(tmp_path, es)
        h = _har(tape)
        h["log"]["entries"][1], h["log"]["entries"][2] = h["log"]["entries"][2], h["log"]["entries"][1]
        _save(tape, h)
        script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/poll"}, {"method": "GET", "path": "/poll"}]
    else:
        es = _timed([page("/a"), entry(url=H + "/poll?ts=a", body='{"n":1}', mime="application/json", rtype="Fetch"),
                     entry(url=H + "/poll?ts=ab", body='{"n":2}', mime="application/json", rtype="Fetch")], [0, 3, 3.5])
        tape, key = redact(tmp_path, es)
        script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/poll?ts=q1"}, {"method": "GET", "path": "/poll?ts=q2"}]
    r = run(tmp_path, tape, script, key=key)
    bodies = [b for _, b in (r.seen or [])[1:]]
    assert bodies == ['{"n":1}', '{"n":2}'], f"{how}: answers out of recorded order: {bodies}\n{r.explain()}"


def test_r8_126_re_redacting_keeps_a_path_segments_hash(tmp_path):
    """Codex 9: `GET /verify/246810` redacted, then redacted again with its own key. The second pass reads the
    placeholder `tfredacted-path-1` after `/verify/` as random-looking and hashes the placeholder over the original
    hash: an identical agent then fails under --strict."""
    from contract_kit import tf
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/verify/246810", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    again = str(tmp_path / "again")
    cp = tf("redact", os.path.join(tape, "tape.har"), again, "--key-file", key)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    r = run(tmp_path, again, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/verify/246810"}], "--strict", "--fail-on", "off-script,values", key=key)
    assert r.rc == 0, f"the right code fails after re-redaction\n{r.explain()}"


def test_r8_127_a_bare_tape_har_finds_its_default_key(tmp_path):
    """Codex 10: on the recording machine the key sits at the default path (~/.trumanflow/keys/<tape_id>.key). `run`
    given tape.har directly (no folder) looks the key up by the sidecar's tape id only, finds none, and --strict exits
    2. The HAR carries its tape id and seal. (HOME is swapped: no Chrome runs here.)"""
    from contract_kit import http_agent, run_cli
    from driver import har
    home = str(tmp_path / "home")
    os.makedirs(home)
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(*_timed([page("/a"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))))
    cp = tf("redact", str(raw), str(tmp_path / "t"), home=home)
    assert cp.returncode == 0, cp.stdout + cp.stderr
    script = tmp_path / "s.json"
    script.write_text(json.dumps(_RIGHT))
    r = run_cli(os.path.join(str(tmp_path / "t"), "tape.har"), http_agent(str(script)), "--strict", "--fail-on", "values", mode="http", home=home)
    assert r.rc == 0, f"a bare tape.har didn't find its key at the default path\n{r.explain()}"


@pytest.mark.parametrize("num", ["472913", "4.72913e5"], ids=["integer", "exponent"])
def test_r8_128_a_numeric_otp_in_graphql_variables(tmp_path, num):
    """Codex 12: a GraphQL GET's `variables` with a numeric OTP. The integer becomes an unquoted placeholder inside the
    variables JSON (it no longer parses); the exponent form survives. Expect valid JSON with the number gone."""
    from urllib.parse import parse_qs, urlsplit
    v = '{"otp":' + num + '}'
    url = H + "/graphql?query=" + quote("query V($otp:Int){verify(otp:$otp)}") + "&variables=" + quote(v)
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=url, body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    got = parse_qs(urlsplit(_har(tape)["log"]["entries"][1]["request"]["url"]).query)["variables"][0]
    assert num not in got, f"the OTP survives in variables: {got}"
    json.loads(got)


def test_r8_129_a_malformed_seal_mac_is_a_broken_seal(tmp_path):
    """Codex 13: a seal whose `mac` is the string "é" passes the type check and makes hmac.compare_digest raise
    TypeError: exit 3. A7.1: a broken seal, the warning, and exit 2 under --fail-on any."""
    tape, key = _transfer_tape(tmp_path)
    side = _side(tape)
    side["seal"]["mac"] = "é"
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"), ensure_ascii=False)
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "any", key=key)
    assert r.rc == 2 and not traceback_in(r.stdout + r.stderr), f"a malformed seal mac: exit {r.rc}\n{r.explain()}"


# ==== Codex 11 and 15 (round-8 leads needing Chrome) ==========================================================================
@needs_chrome
def test_r8_140_a_reset_url_nested_in_the_start_url_is_redacted_in_the_sidecar(tmp_path):
    """Codex 11: the start URL carries a reset destination in a redirect parameter
    (`/login?next=/reset/<token>`), and the reset page is never requested on its own. `run` masks it when printing
    (it walks nested URLs), but the recording sidecar's collector reads only the outer URL, so trumanflow.json keeps
    the token. A5: the start-URL credential is redacted in both places."""
    from contract_site import ContractSite
    site = ContractSite().start()
    try:
        tok = site.reset_token
        async def nothing(port):
            import asyncio
            await asyncio.sleep(3)
        rec = record_cli(str(tmp_path / "t"), nothing, "--start-url", f"{site.url}/login?next=" + quote(f"/reset/{tok}", safe=""),
                         "--key-file", str(tmp_path / "k"))
    finally:
        site.stop()
    side = open(os.path.join(rec["dir"], "trumanflow.json"), encoding="utf-8").read()
    assert tok not in side, "the nested reset token is in trumanflow.json"


@needs_chrome
@pytest.mark.parametrize("latency", ["none", "recorded"])
def test_r8_141_a_clean_close_with_a_pending_delayed_response_is_not_a_replay_error(tmp_path, latency):
    """Codex 15, wider than reported: the agent starts a fetch (recorded wait 1.5 s), closes Chrome cleanly
    (Browser.close) while it's pending, works locally for 2.5 s, and exits 0. Fulfilling the pending request then hits
    the closed session ("Session with given id not found", or "no close frame") and is logged as a replay error:
    exit 3, with `--latency recorded` and without it (4 of 4 runs on 6b07571). A clean close keeps the run's result:
    a request the agent abandoned by closing the browser is at most a warning."""
    from contract_kit import run_cli
    from driver import write_tape
    slow = entry(url=H + "/api/slow", body="{}", mime="application/json", rtype="Fetch")
    slow["time"] = 1500
    slow["timings"] = {"send": 0, "wait": 1500, "receive": 0}
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0), dict(slow, _index=1)]}}, H + "/")
    agent = [sys.executable, os.path.join(SITES, "browser_end_agent.py"), "close-pending", H + "/api/slow"]
    r = run_cli(tape, agent, "--latency", latency, timeout=60)
    assert r.rc != 3, f"a clean close with a pending response became a replay error ({latency})\n{r.explain()}"
