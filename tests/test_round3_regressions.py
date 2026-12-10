"""Regression tests for QA round 3 (woqsi/ops#57, items 1-9) and contract amendment A3 (#55): typing chains on both
sides (A1.6d), numeric path codes (A3.1), OAuth form_post codes (A3.2), plural token keys, sub-millisecond order.
Synthetic tapes; no Chrome. Every secret and value here is made up."""

import json
from urllib.parse import quote

import pytest
from helpers import entry, har
from test_pass_rule import B, J, at, diff, get, redacted
from test_round1_regressions import xhr

from trumanflow.har import _iso
from trumanflow.redact import redact_har
from trumanflow.scan import scan_har
from trumanflow.tape import Tape


def keys(values, gap=0.15):
    """A recorded page, then an autocomplete with these values, `gap` seconds apart."""
    return har(get(f"{B}/a", 0), *[xhr("/api/s?q=" + quote(v), 3 + gap * i, J({"q": v})) for i, v in enumerate(values)])


def agent(h, values, gap=0.15):
    t = Tape(h)
    t.match("GET", f"{B}/a", resource_type="Document")
    for i, v in enumerate(values):
        t.match("GET", f"{B}/api/s?q=" + quote(v), resource_type="XHR")
        t.calls[-1].t = 100 + gap * i
    return diff(t, fail_on=("any",))


# ---- A1.6d agent side (QA items 4, 5, 8, 9) -------------------------------------------------------------------------
def test_item4_two_member_prefix_pair_is_not_typing():
    d = agent(keys(["12"]), ["1", "12"])
    assert d["off_script"] and d["off_script"][0]["url"].endswith("q=1")


def test_item5_an_empty_box_ends_the_chain():
    seq = ["l", "la", "lap", "lapt", "lapto", "laptop", "lapto", "lapt", "lap", "la", "l", "",
           "p", "ph", "pho", "phon", "phone"]
    d = agent(keys(["p", "ph", "pho", "phon", "phone"]), seq)
    off = [o["url"].rsplit("=", 1)[1] for o in d["off_script"]]
    # the abandoned search (its chain ends off the tape, so nothing in it folds: A4.1) is off-script; the cleared
    # box starts the next typing chain and folds with it (A4.2)
    assert {"l", "la", "laptop"} <= set(off) and "" not in off
    assert any(f["url"].endswith("q=") for f in d["folded"])


@pytest.mark.parametrize("values,final", [(["n", "ni", "nih", "niha", "nihao", "你好"], "你好"),
                                          (["r", "ら", "らp", "らっ", "らっp", "らっぷ", "ラップ"], "ラップ")],
                         ids=["pinyin", "romaji-kana"])
def test_item8_ime_composition_by_an_agent_is_off_script(values, final):
    """#90 (AC 46): agent tools send growing prefixes; input-method steps by an agent are off-script."""
    from helpers import strict_expectation, vals
    d = agent(keys([final]), values)
    folded, off = strict_expectation(values, [final])
    assert set(vals(d["folded"])) == folded and set(vals(d["off_script"])) == off and off


def test_item9_a_mid_word_insert_by_an_agent_is_off_script():
    """#90: `l` is a prefix of laptop and folds; lp ... lptop are off-script."""
    from helpers import vals
    d = agent(keys(["laptop"]), ["l", "lp", "lpt", "lpto", "lptop", "laptop"])
    assert vals(d["folded"]) == ["l"] and vals(d["off_script"]) == ["lp", "lpt", "lpto", "lptop"]


def test_a16d_a_latin_substitution_is_not_typing():
    d = agent(keys(["123"]), ["12", "13", "123"])
    assert d["off_script"], "12 -> 13 is a substitution, not typing"


def test_a16d_paste_mid_typing_still_folds():
    assert agent(keys(["laptop"]), ["l", "la", "laptop"])["verdict"] == "matched"


def test_a16d_accepted_gap_prefix_items_fold():
    """Accepted gap (#55, A3): sku=1, 12, 123 is a 3-member prefix chain, so it folds; the last value is compared."""
    d = agent(keys(["123"]), ["1", "12", "123"])
    assert d["verdict"] == "matched" and len(d["folded"]) == 2


# ---- A1.6d recorded side (QA item 2) --------------------------------------------------------------------------------
def test_item2_recorded_items_loaded_one_by_one_are_each_required():
    h = har(get(f"{B}/dash", 0), *[xhr(f"/api/item?id={i}", 3 + 0.3 * i, J({"id": i})) for i in (1, 2, 3)])
    t = Tape(h)
    t.match("GET", f"{B}/dash", resource_type="Document")
    t.match("GET", f"{B}/api/item?id=3", resource_type="XHR")
    d = diff(t, fail_on=("missed",))
    assert sorted(m["url"].rsplit("=", 1)[1] for m in d["missed"]) == ["1", "2"]


def test_item2_a_recorded_typing_chain_still_folds_to_its_last_member():
    d = agent(keys(["l", "la", "lap", "lapt", "lapto", "laptop"]), ["laptop"])
    assert d["verdict"] == "matched" and d["missed"] == []


# ---- A3.1 numeric code after a sensitive segment (QA item 6) ---------------------------------------------------------
@pytest.mark.parametrize("route", ["/verify/482913", "/confirm/90817263", "/magic/559201", "/token/1234567"])
def test_item6_numeric_code_after_a_sensitive_segment_is_redacted_and_scanned(route):
    code = route.rsplit("/", 1)[1]
    raw = har(get(B + route, 1, f"<p>Code {code} accepted</p>"))
    assert any(f["kind"] == "path-code" for f in scan_har(raw))
    h, key = redacted(raw)
    assert code not in json.dumps(h)
    t = Tape(h, key=key)
    assert t.match("GET", B + route, resource_type="Document").status == 200  # still served, compared by hash
    assert diff(t)["value_differences"] == []


def test_item6_short_numbers_and_words_after_a_sensitive_segment_stay():
    h, _ = redacted(har(get(f"{B}/verify/email", 1), get(f"{B}/reset/12345", 2)))
    urls = [e["request"]["url"] for e in h["log"]["entries"]]
    assert urls == [f"{B}/verify/email", f"{B}/reset/12345"]


# ---- A3.2 OAuth form_post code (QA item 7) ---------------------------------------------------------------------------
def test_item7_form_post_code_is_redacted_everywhere():
    code = "SplxlOBeZQQYbYS6WxSbIA9q"
    page = get(f"{B}/authorize", 1, '<form method=post action="/cb"><input type=hidden name="code" value="'
               f'{code}"><input type=hidden name="state" value="st-1"></form>')
    cb = at(entry("POST", f"{B}/cb", post=f"code={code}&state=st-1", body="<p>signed in</p>"), 2)
    js = at(entry("POST", f"{B}/token", post=J({"code": code, "state": "st-1"}), post_mime="application/json",
                  rtype="Fetch", mime="application/json", body="{}"), 3)
    h, _ = redacted(har(page, cb, js))
    assert code not in json.dumps(h)


def test_item7_a_plain_code_field_stays_personal():
    h, _ = redacted(har(at(entry("POST", f"{B}/promo", post="code=SAVE10", body="<p>applied SAVE10</p>"), 1)))
    assert "applied SAVE10" in json.dumps(h)


# ---- item 1: plural token keys still hold tokens ----------------------------------------------------------------------
@pytest.mark.parametrize("body", [{"access_tokens": ["Opq8Zx3Lm7Vb2Nw9Rt4Ys"]},
                                  {"tokens": {"access": "Opq8Zx3Lm7Vb2Nw9Rt4Ys", "expires_in": 3600}},
                                  {"api_tokens": [{"name": "ci", "value": "Opq8Zx3Lm7Vb2Nw9Rt4Ys"}]}],
                         ids=["access_tokens", "tokens.access", "api_tokens"])
def test_item1_plural_token_keys_still_hold_tokens(body):
    h, _ = redact_har(har(xhr("/api/me", 0, json.dumps(body))))
    assert "Opq8Zx3Lm7Vb2Nw9Rt4Ys" not in json.dumps(h)


def test_item1_counts_and_token_type_stay_readable():
    body = {"usage": {"prompt_tokens": 1234, "total_tokens": 6912}, "token_type": "Bearer", "max_tokens": 1024}
    h, _ = redact_har(har(xhr("/api/llm", 0, json.dumps(body)),
                          at(entry("POST", f"{B}/v1/chat", post=J({"max_tokens": 1024, "prompt": "hi"}),
                                   post_mime="application/json", rtype="Fetch", body="{}"), 1)))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert json.loads(text) == body
    assert scan_har(har(xhr("/api/llm", 0, json.dumps(body))), min_severity="medium") == []


# ---- item 3: sub-millisecond order ------------------------------------------------------------------------------------
def test_item3_start_times_keep_microseconds():
    assert _iso(1796000000.123456).endswith(".123456Z")


def test_item3_monotonic_start_orders_requests_under_a_millisecond_apart():
    a = at(entry("POST", f"{B}/api/step-a", post="x=1", rtype="Fetch", body="{}"), 1, ms=0.3)
    b = at(entry("POST", f"{B}/api/step-b", post="x=2", rtype="Fetch", body="{}"), 1, ms=0.3)  # same ms on the wall clock
    a["_tfStart"], b["_tfStart"] = 5000.000100, 5000.000500  # a ended (100 + 300 µs) before b started
    t = Tape(har(a, b))
    t.match("POST", f"{B}/api/step-b", "x=2", "application/x-www-form-urlencoded", "Fetch")
    t.match("POST", f"{B}/api/step-a", "x=1", "application/x-www-form-urlencoded", "Fetch")
    assert "order" in diff(t, fail_on=("order",))["failed_on"]
