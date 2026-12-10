# ruff: noqa: E501
"""Round 3 attacks (woqsi/ops#57), written against Amendment A2 (woqsi/ops#55, comment 7493864190):

* the round-2 `order` flake, pinned: start times are written at millisecond precision, so two writes that run one
  after the other on a fast endpoint can look overlapping (unordered) and a swapped order goes unseen;
* A1.6c typing chains: paste, IME composition, a mid-word cursor edit, a prefix-related but different value
  (sku=1 -> sku=12), and an abandoned search bridged by an empty box;
* A2.4: a numeric verification code after a sensitive path segment.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import Tapes, assert_strict, needs_chrome, qval, recipe_then_any, slow  # noqa: E402
from driver import entry  # noqa: E402
from test_attack_round2 import _tape_text, page, redact, run  # noqa: E402

H = "https://r2.example.test"
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _keys(tmp, values, start_gap=0.15):
    """A recorded autocomplete with these query values (each 0.15 s apart), after a page load 3 s earlier."""
    es = [page("/a")] + [entry(url=H + "/api/s?q=" + quote(v), body=json.dumps({"q": v}), mime="application/json",
                               rtype="Fetch") for v in values]
    for i, e in enumerate(es):
        t = NOW + dt.timedelta(seconds=0 if i == 0 else 3 + start_gap * (i - 1))
        e["startedDateTime"] = t.isoformat().replace("+00:00", "Z")
        e["time"] = 50
    return redact(tmp, es)


def _agent(values):
    return [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": "/api/s?q=" + quote(v)} for v in values]


# ---- 1. the order flake, pinned ----------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def site():
    from contract_site import ContractSite
    s = ContractSite().start()
    yield s
    s.stop()


@needs_chrome
def test_r3_01_recorded_start_times_keep_sub_millisecond_precision(site, tmp_path):
    """Pinned (round 2's flake). Order is decided from startedDateTime + time, but the recorder writes startedDateTime
    truncated to the millisecond, and a local write takes under 1 ms. Measured on 12 recordings of /seq (POST a, then
    POST b, awaited): 2 of 12 made b look as if it started before a ended, so a and b were unordered and an agent
    that swaps them wasn't caught. The tape must keep start times precise enough to order them."""
    import flows
    from contract_kit import record_cli
    rec = record_cli(str(tmp_path / "seq"), lambda port: flows.run(port, site.url, "seq", "human"),
                     "--key-file", str(tmp_path / "k"))
    steps = [e for e in rec["har"]["log"]["entries"] if "/api/step-" in e["request"]["url"]]
    starts = [e["startedDateTime"] for e in steps]
    frac = [len(m.group(1)) for s in starts if (m := re.search(r"\.(\d+)", s))]
    precise = [e.get("_tfStart") for e in steps]
    # A3: either sub-millisecond startedDateTime, or a precise per-entry start (`_tfStart`, as A3 suggests)
    ok = (frac and min(frac) >= 4) or (all(isinstance(x, (int, float)) for x in precise) and precise[0] < precise[1])
    assert ok, f"start times are only {min(frac or [0])}-digit fractions and there's no precise start: {starts}"


@needs_chrome
@slow
def test_r3_02_swapped_sequential_writes_are_always_an_order_divergence(site, tmp_path):
    """End to end, 8 fresh recordings: the agent swaps two awaited writes every time; every run must report `order`."""
    tapes = Tapes(site, str(tmp_path))
    misses = []
    for i in range(8):
        tapes.cache.clear()
        r = tapes.run("seq", "reversed", "--fail-on", "order")
        if r.rc != 1:
            misses.append(i)
    assert not misses, f"order swap missed in {len(misses)}/8 recordings: {misses}"


# ---- 2. typing chains (A1.6c, now A1.6d: 3+ members, prefix or one-character insert/delete steps, an empty value
# ends the chain, an IME-only last-step replacement) -------------------------------------------------------------------------------------------------------
def test_r3_03_paste_mid_typing_folds(tmp_path):
    """Guard: the person typed `laptop`; the agent types `l`, `la`, then pastes the rest (`laptop`). Still a typing chain."""
    tape, key = _keys(tmp_path, ["laptop"])
    recipe_then_any(lambda *f: run(tmp_path, tape, _agent(["l", "la", "laptop"]), *f, key=key))


@pytest.mark.parametrize("values,final", [(["n", "ni", "nih", "niha", "nihao", "你好"], "你好"),
                                          (["r", "ら", "らp", "らっ", "らっp", "らっぷ", "ラップ"], "ラップ")],
                         ids=["pinyin", "romaji-kana"])
def test_r3_04_ime_composition_is_typing(tmp_path, values, final):
    """Flipped by #90 (AC 46): agent-side folding is strict prefixes of an on-tape value in the same run. No agent
    tool we checked composes through an input method (#90), so an agent run that does (`nihao -> 你好`, romaji ->
    kana) gets its not-on-tape reads off-script with reason `query`, none folded. (Found as a false FAIL in round 3,
    when the rule forgave IME on the agent side.)"""
    tape, key = _keys(tmp_path, [final])
    r = run(tmp_path, tape, _agent(values), "--fail-on", "off-script", key=key)
    assert r.rc == 1, r.explain()
    assert_strict(r, values, {final}, qval)


def test_r3_05_mid_word_cursor_edit_is_typing(tmp_path):
    """Flipped by #90 (AC 46): the agent types `lptop`, moves the cursor and inserts the missing `a`. Only `l` is a
    prefix of the on-tape `laptop`; `lp` ... `lptop` are off-script (reason `query`), and `l` folds."""
    vals = ["l", "lp", "lpt", "lpto", "lptop", "laptop"]
    tape, key = _keys(tmp_path, ["laptop"])
    r = run(tmp_path, tape, _agent(vals), "--fail-on", "off-script", key=key)
    assert r.rc == 1, r.explain()
    assert_strict(r, vals, {"laptop"}, qval)


@pytest.mark.parametrize("gap", [0.15, 0.0], ids=["150ms-apart", "back-to-back"])
def test_r3_06_prefix_related_but_a_different_item(tmp_path, gap):
    """False PASS, contract hole (A1.6c folds any prefix pair). The agent looks up sku=1 (another product, not on the
    tape), then sku=12, the one the person bought. `1` is a prefix of `12`, so the lookup of the wrong product folds
    and the run MATCHES. A typing chain needs at least a few keystrokes, not one earlier value.

    Since #76 (A4.4), the same two reads within 100 ms are a two-event fill and fold, listed in `folded`: back to
    back, the read must be listed and `--fail-on folded` must fail it. 150 ms apart it is off-script, as before."""
    es = [page("/shop"), entry(url=H + "/api/price?sku=12", body='{"sku":"12","price":10}', mime="application/json", rtype="Fetch")]
    for i, e in enumerate(es):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=3 * i)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    tape, key = redact(tmp_path, es)
    script = [{"method": "GET", "path": "/shop"}, {"method": "GET", "path": "/api/price?sku=1"}]
    script += [{"sleep": gap}] if gap else []
    script += [{"method": "GET", "path": "/api/price?sku=12"}]
    if gap:
        r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
        assert r.rc == 1, f"looking up sku=1 before sku=12 was folded as typing\n{r.explain()}"
    else:
        r = run(tmp_path, tape, script, "--fail-on", "folded", key=key)
        folded = [f.get("url", "") for f in r.report.get("folded") or []]
        assert r.rc == 1 and any(u.endswith("sku=1") for u in folded), f"A4.4: sku=1 isn't listed in folded\n{r.explain()}"


def test_r3_07_an_abandoned_search_bridged_by_an_empty_box(tmp_path):
    """False PASS. The agent searches `laptop` (not on the tape), clears the box, then searches `phone`, the person's
    search. The empty value is a prefix of everything, so laptop ... l, "", p ... phone is one 'typing chain' and the
    abandoned search folds. An empty value should end a typing chain."""
    tape, key = _keys(tmp_path, ["p", "ph", "pho", "phon", "phone"])
    agent = ["l", "la", "lap", "lapt", "lapto", "laptop", "lapto", "lapt", "lap", "la", "l", "", "p", "ph", "pho", "phon", "phone"]
    r = run(tmp_path, tape, _agent(agent), "--fail-on", "off-script", key=key)
    assert r.rc == 1, f"the abandoned 'laptop' search was folded away\n{r.explain()}"


# ---- 3. A2.4: a numeric code after a sensitive segment ------------------------------------------------------------------------------
@pytest.mark.parametrize("route", ["/verify/482913", "/confirm/90817263", "/magic/559201"])
def test_r3_08_numeric_code_after_a_sensitive_segment_is_redacted(tmp_path, route):
    """Leak. A2.4 rewrites the segment after reset/verify/confirm/magic only if it looks random (8+ letters with
    digits, or 16+ high-entropy) or has a key shape. A one-time numeric code in the path (/verify/482913) has
    neither, so it stays on the tape. Digits-only values of 6+ after these segments are codes, not words."""
    code = route.rsplit("/", 1)[1]
    tape, key = redact(tmp_path, [page(route, f"<!doctype html><p>Code {code} accepted</p>")])
    assert code not in _tape_text(tape), f"the one-time code in {route} is on the tape"


def test_r3_09_word_after_a_sensitive_segment_stays_readable(tmp_path):
    """A2.4 guard: /reset/password and /verify/email stay readable and replay."""
    tape, key = redact(tmp_path, [page("/reset/password", "<!doctype html><h1>Choose a new password</h1>")])
    assert "/reset/password" in _tape_text(tape) and "Choose a new password" in _tape_text(tape)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/reset/password"}], "--fail-on", "any", key=key)
    assert r.rc == 0, r.explain()



# ---- 4. white-box holes in the round-2 fixes (3361318..eaba338) -----------------------------------------------------------------
def test_r3_10_recorded_items_loaded_one_by_one_are_each_required(tmp_path):
    """False PASS. A1.6c only limits the agent side; on the recorded side every chain still folds to its last member,
    typing or not. A page that loads three records one by one (?id=1, ?id=2, ?id=3 within 2 s) needs only id=3, so an
    agent that never loads 1 and 2 MATCHES. A non-typing recorded chain should require every member."""
    es = [page("/dash")] + [entry(url=H + f"/api/item?id={i}", body=json.dumps({"id": i}), mime="application/json",
                                  rtype="Fetch") for i in (1, 2, 3)]
    for i, e in enumerate(es):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=0 if i == 0 else 3 + 0.3 * i)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/dash"}, {"method": "GET", "path": "/api/item?id=3"}],
            "--fail-on", "missed", key=key)
    missed = sorted(m["url"].rsplit("=", 1)[1] for m in r.report.get("missed") or [] if "/api/item" in m["url"])
    assert r.rc == 1 and missed == ["1", "2"], f"records 1 and 2 were never loaded, yet nothing is missed\n{r.explain()}"


@pytest.mark.parametrize("body", [{"access_tokens": ["Opq8Zx3Lm7Vb2Nw9Rt4Ys"]},
                                  {"tokens": {"access": "Opq8Zx3Lm7Vb2Nw9Rt4Ys", "expires_in": 3600}},
                                  {"api_tokens": [{"name": "ci", "value": "Opq8Zx3Lm7Vb2Nw9Rt4Ys"}]}],
                         ids=["access_tokens", "tokens.access", "api_tokens"])
def test_r3_11_plural_token_keys_still_hold_tokens(tmp_path, body):
    """Leak (from the round-2 fix for token_type). Names are 'denoised' by deleting `tokens`, `token_type`,
    `token_count` before the secret check, so a key that holds real tokens under a plural name (`access_tokens`,
    `tokens`, `api_tokens`) isn't secret any more and its values stay on the tape."""
    tape, key = redact(tmp_path, [entry(url=H + "/api/me", body=json.dumps(body), mime="application/json", rtype="Fetch")])
    assert "Opq8Zx3Lm7Vb2Nw9Rt4Ys" not in _tape_text(tape), "a token under a plural token key survives redaction"


def test_r3_12_oauth_code_in_a_fragment_is_redacted(tmp_path):
    """Leak (A2.3 reads query strings only). SPAs and OpenID hybrid flows return `#code=…&state=…` in the fragment
    (response_mode=fragment). §3.2 parses fragments like a query, so the code next to state is the same credential."""
    code = "SplxlOBeZQQYbYS6WxSbIA9q"
    es = [entry(url=H + "/authorize?client_id=app&response_mode=fragment", status=302, body="", rtype="Document",
                resp_headers={"Location": f"{H}/cb#code={code}&state=Kq8Zx3Lm7Vb2Nw9Rt4Ys"}),
          page("/cb", "<!doctype html><script>/* reads location.hash */</script>")]
    es[1]["request"]["url"] = f"{H}/cb#code={code}&state=Kq8Zx3Lm7Vb2Nw9Rt4Ys"
    for i, e in enumerate(es):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    tape, key = redact(tmp_path, es)
    assert code not in _tape_text(tape), "the OAuth code in a fragment is on the tape"


def test_r3_13_oauth_form_post_code_is_redacted(tmp_path):
    """Leak. With response_mode=form_post the authorization server answers with an auto-submitting page holding
    <input type=hidden name=code value=…> and name=state, and the browser POSTs code and state as a form body. The
    code is a credential there too, but `code` in a body is a personal name (hidden in the request only) and an
    input named `code` isn't a secret attribute, so the page keeps it."""
    code = "SplxlOBeZQQYbYS6WxSbIA9q"
    form = (f"<!doctype html><body onload='document.forms[0].submit()'><form method=post action='{H}/cb'>"
            f"<input type=hidden name=code value='{code}'><input type=hidden name=state value='Kq8Zx3Lm7Vb2Nw9Rt4Ys'>"
            "</form></body>")
    es = [entry(url=H + "/authorize?client_id=app&response_mode=form_post", body=form, rtype="Document"),
          entry(method="POST", url=H + "/cb", post=f"code={code}&state=Kq8Zx3Lm7Vb2Nw9Rt4Ys", body="<p>signed in</p>",
                rtype="Document")]
    for i, e in enumerate(es):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    tape, key = redact(tmp_path, es)
    assert code not in _tape_text(tape), "the form_post authorization code is on the tape"
