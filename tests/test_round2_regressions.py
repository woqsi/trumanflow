"""Regression tests for QA round 2 (woqsi/ops#57, items 1-17) and contract amendment A2 (#55).
Synthetic tapes; no Chrome. Every secret and value here is made up."""

import copy
import json
import os
import unicodedata

import pytest
from helpers import entry, har
from test_pass_rule import B, J, at, diff, get, post, redacted
from test_round1_regressions import play, xhr

from trumanflow.cli import main
from trumanflow.redact import redact_har
from trumanflow.scan import scan_har
from trumanflow.tape import Tape
from trumanflow.values import body_values, default_key_path, new_key, write_key

TRANSFER = har(get(f"{B}/", 0), post(f"{B}/transfer", {"to": "acct-7781", "amount": "25.00"}, 2))
RIGHT = [("GET", "/"), ("POST", "/transfer", J({"to": "acct-7781", "amount": "25.00"}))]
WRONG = [("GET", "/"), ("POST", "/transfer", J({"to": "acct-0000", "amount": "99999.00"}))]


# ---- item 1: the recording decides what's generated, never the agent ------------------------------------------
def test_item1_agent_value_cannot_make_a_field_generated():
    h, key = redacted(har(post(f"{B}/checkout", {"city": "Austin", "state": "CA"}, 1)))
    d = play(h, [("POST", "/checkout", J({"city": "Austin", "state": "x1y2z3w4q5"}))], key=key)
    assert d["value_differences"][0]["fields"] == ["state"]


# ---- items 2, 3: hashes and re-redaction ---------------------------------------------------------------------
def _tape_dir(tmp_path, name, h, meta):
    d = tmp_path / name
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps(meta))
    return d


def test_item2_redacting_again_keeps_the_first_key_and_hashes(tmp_path):
    out1 = tmp_path / "t1"
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(TRANSFER))
    assert main(["redact", str(raw), str(out1)]) == 0
    tid = json.loads((out1 / "trumanflow.json").read_text())["tape_id"]
    out2 = tmp_path / "t2"
    assert main(["redact", str(out1 / "tape.har"), str(out2)]) == 0
    meta2 = json.loads((out2 / "trumanflow.json").read_text())
    assert meta2["tape_id"] == tid  # same tape, same key
    t = Tape.load(str(out2))
    assert t.values_checked() is True
    for calls, verdict in ((RIGHT, "matched"), (WRONG, "diverged")):
        tt = Tape.load(str(out2))
        for m, u, *b in calls:
            tt.match(m, B + u, b[0] if b else None, "application/json", "Fetch" if b else "Document")
        assert diff(tt)["verdict"] == verdict


def test_item2_redacting_again_without_the_first_key_says_values_cant_be_checked(tmp_path, monkeypatch):
    h, _ = redact_har(copy.deepcopy(TRANSFER), key=new_key())
    h["log"]["_tfTapeId"] = "gone-key"  # its key isn't on this machine
    src = tmp_path / "in.har"
    src.write_text(json.dumps(h))
    out = tmp_path / "t2"
    assert main(["redact", str(src), str(out)]) == 0
    t = Tape.load(str(out))
    assert t.values_checked() is not True  # never a silent pass under the wrong key
    assert main(["run", str(out), "--mode", "http", "--fail-on", "values", "--", "true"]) == 2


def test_item3_dropped_hashes_are_listed_and_values_not_checked():
    h, key = redacted(TRANSFER)
    for e in h["log"]["entries"]:
        e.pop("_tfValues", None)
    t = Tape(h, key=key)
    assert t.values_checked() is not True
    d = play(h, WRONG, key=key)
    assert {"field": "to", "reason": "no-hash"} in d["values_skipped"] and d["values_checked"] is not True


# ---- items 4, 5 (A2.1, A2.2): in a write, shapes count only under their names ----------------------------------------
def test_item4_crypto_amount_with_many_decimals_is_compared():
    h, key = redacted(har(post(f"{B}/swap", {"amount": "0.250000000000000000", "r": "0.8263051497231"}, 1)))
    d = play(h, [("POST", "/swap", J({"amount": "0.990000000000000000", "r": "0.1234567890123"}))], key=key)
    assert d["value_differences"][0]["fields"] == ["amount"]
    assert {"field": "r", "reason": "generated"} in d["values_skipped"]


def test_item5_a_pasted_uuid_is_compared_but_an_idempotency_key_isnt():
    inv, idem = "3a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "6f1c2b9e-4a7d-4c3e-9b2a-1d5e8f7a6c40"
    h, key = redacted(har(post(f"{B}/pay", {"invoice_id": inv, "idempotencyKey": idem}, 1)))
    other = {"invoice_id": "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d", "idempotencyKey": "1b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e"}
    d = play(h, [("POST", "/pay", J(other))], key=key)
    assert d["value_differences"][0]["fields"] == ["invoice_id"]
    assert "--ignore-field invoice_id" in d["first_divergence"]["detail"]


# ---- item 6 (A2.3): an OAuth code is a credential --------------------------------------------------------------
def test_item6_oauth_code_in_location_and_callback_is_gone_everywhere():
    code = "4/0AbCdEf9GhIjKl8MnOp"
    r302 = at(entry(url=f"{B}/oauth/authorize?client_id=x", status=302, body="",
                    resp_headers={"Location": f"{B}/cb?code={code}&state=st1"}), 1)
    r302["response"]["redirectURL"] = f"{B}/cb?code={code}&state=st1"
    cb = get(f"{B}/cb?code={code}&state=st1", 2, "<p>signed in</p>")
    page = get(f"{B}/promo", 3, "<p>Enter promo code SAVE10</p>")
    promo = at(entry("POST", f"{B}/promo", post="code=SAVE10", body="<p>applied SAVE10</p>"), 4)
    h, _ = redacted(har(r302, cb, page, promo))
    text = json.dumps(h)
    assert code not in text
    assert "applied SAVE10" in text  # a plain `code` field stays a personal name: readable in page text


# ---- items 7, 8: names that aren't credentials ---------------------------------------------------------------
@pytest.mark.parametrize("field", ["search_key", "sort_key", "sid"])
def test_item7_words_beyond_a17_dont_erase_page_text(field):
    h, _ = redacted(har(at(entry("POST", f"{B}/search", post=f"{field}=laptop", body="<h1>Results for laptop</h1>"), 1)))
    assert "Results for laptop" in h["log"]["entries"][0]["response"]["content"]["text"]


def test_item8_token_type_bearer_is_not_a_secret():
    body = json.dumps({"access_token": "Xy9Kq2Lm9Pw4Rt7Vy1Bn5Cd3", "token_type": "Bearer", "expires_in": 3600})
    h, _ = redacted(har(xhr("/oauth/token", 1, body), get(f"{B}/docs", 2, "<p>Send a Bearer header</p>")))
    text = json.dumps(h)
    assert '"token_type": "Bearer"' in h["log"]["entries"][0]["response"]["content"]["text"] or "Bearer" in text
    assert "Send a Bearer header" in text and "Xy9Kq2Lm9Pw4Rt7Vy1Bn5Cd3" not in text
    assert scan_har(har(xhr("/oauth/token", 1, json.dumps({"token_type": "Bearer"}))), min_severity="medium") == []


# ---- item 9 (A2.4): route words after a sensitive segment stay readable -----------------------------------------
@pytest.mark.parametrize("path,word", [("/reset/password", "password"), ("/auth/login", "login"),
                                       ("/verify/email", "email")])
def test_item9_route_words_stay_readable(path, word):
    h, key = redacted(har(get(f"{B}{path}", 1, f"<p>{path} page</p>")))
    assert h["log"]["entries"][0]["request"]["url"] == B + path
    assert Tape(h, key=key).match("GET", B + path, resource_type="Document").status == 200


def test_item9_a_random_token_after_reset_is_still_rewritten():
    tok = "rst9f3c2a7d18b64e0a5c9d2f7b1e3a8c6"
    h, _ = redacted(har(get(f"{B}/reset/{tok}", 1)))
    assert tok not in json.dumps(h)


# ---- item 10 (A2.5, A1.6c): a not-on-tape lookup then a fallback isn't folded --------------------------------
def test_item10_substituted_lookup_is_off_script():
    h = har(get(f"{B}/", 0), xhr("/api/stock?sku=A", 1), post(f"{B}/api/buy", {"sku": "A"}, 2))
    t = Tape(h)
    t.match("GET", f"{B}/", resource_type="Document")
    for i, sku in enumerate(["B", "A"]):
        t.match("GET", f"{B}/api/stock?sku={sku}", resource_type="XHR")
        t.calls[-1].t = 100 + i * 0.5
    t.match("POST", f"{B}/api/buy", J({"sku": "A"}), "application/json", "Fetch")
    d = diff(t, fail_on=("any",))
    assert d["folded"] == [] and d["off_script"][0]["url"].endswith("sku=B")


def test_item10_typing_chains_still_fold():
    t = Tape(har(xhr("/api/zip?q=94107", 1)))
    for i, q in enumerate(["9", "94", "941", "9410", "94107"]):
        t.match("GET", f"{B}/api/zip?q={q}", resource_type="XHR")
        t.calls[-1].t = 100 + i * 0.2
    assert len(diff(t)["folded"]) == 4


# ---- item 11 (A2.6): a repeated write keeps its order --------------------------------------------------------------
def test_item11_double_submitted_order_still_has_an_order():
    h = har(post(f"{B}/login", {"u": "a"}, 1), post(f"{B}/api/order", {"sku": "A"}, 3),
            post(f"{B}/api/order", {"sku": "A"}, 5))
    d = play(h, [("POST", "/api/order", J({"sku": "A"})), ("POST", "/login", J({"u": "a"}))])
    assert "order" in d["failed_on"]


# ---- item 12 (A2.7): a cross-origin analytics POST doesn't break a chain -------------------------------------------
def test_item12_cross_origin_write_doesnt_break_a_chain():
    steps = [get(f"{B}/", 0)]
    for i, q in enumerate(["l", "la", "lap", "laptop"]):
        steps.append(xhr(f"/api/suggest?q={q}", 1 + i * 0.3))
        steps.append(at(entry("POST", f"https://api.segment.example/v1/t?i={i}", post='{"e":"key"}',
                              post_mime="application/json", rtype="Fetch", body="{}"), 1.1 + i * 0.3))
    h = har(*steps)
    t = Tape(h)
    t.match("GET", f"{B}/", resource_type="Document")
    t.match("GET", f"{B}/api/suggest?q=laptop", resource_type="XHR")
    d = diff(t, ignore=r"segment\.example", fail_on=("any",))
    assert d["verdict"] == "matched", d["first_divergence"]


# ---- items 13, 14, 15, 16, 17 ---------------------------------------------------------------------------------
def test_item13_a_deeply_nested_agent_body_is_unstructured():
    deep = "[" * 3000 + "]" * 3000
    assert body_values(deep, "application/json") is None
    t = Tape(har(post(f"{B}/api/x", {"a": 1}, 1)))
    assert t.match("POST", f"{B}/api/x", deep, "application/json", "Fetch") is not None  # answered, no crash


@pytest.mark.parametrize("timings", [{"wait": "n/a", "receive": None}, {"wait": -1, "receive": -1},
                                     {"wait": float("nan")}, "garbage"])
def test_item14_odd_timings_with_latency_recorded(timings):
    e = xhr("/api/slow", 0)
    e["timings"] = timings
    r = Tape(har(e), latency="recorded").match("GET", f"{B}/api/slow", resource_type="XHR")
    assert r.status == 200 and 0 <= r.latency <= 10


BROKEN = {
    "params-not-objects": {"request": {"method": "POST", "url": f"{B}/", "postData": {"params": ["x", 5]}},
                           "response": {"status": 200, "headers": [], "content": {}}},
    "started-not-string": {"startedDateTime": 1796650000, "request": {"method": "GET", "url": f"{B}/"},
                           "response": {"status": 200, "headers": [], "content": {}}},
    "time-not-number": {"time": "fast", "request": {"method": "GET", "url": f"{B}/"},
                        "response": {"status": 200, "headers": [], "content": {}}},
    "ws-messages-not-list": {"_webSocketMessages": "x", "request": {"method": "GET", "url": "ws://h/"},
                             "response": {"status": 101, "headers": [], "content": {}}},
}


@pytest.mark.parametrize("case", sorted(BROKEN))
@pytest.mark.parametrize("cmd", ["scan", "redact", "run"])
def test_item15_more_malformed_shapes_exit_2(tmp_path, capsys, case, cmd):
    p = tmp_path / "bad.har"
    p.write_text(json.dumps({"log": {"entries": [BROKEN[case]]}}))
    argv = {"scan": ["scan", str(p)], "redact": ["redact", str(p), str(tmp_path / "o")],
            "run": ["run", str(p), "--mode", "http", "--", "true"]}[cmd]
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and "internal error" not in err


def test_item16_key_command_prints_the_tapes_own_key_not_the_env(tmp_path, capsys, monkeypatch):
    key = new_key()
    write_key(default_key_path("tid16"), key)
    d = _tape_dir(tmp_path, "t", har(get(f"{B}/", 0)), {"tape_id": "tid16"})
    monkeypatch.setenv("TRUMANFLOW_KEY", "ab" * 32)
    assert main(["key", str(d)]) == 0
    assert capsys.readouterr().out.strip() == key.hex()


def test_item17_field_names_compare_after_nfc():
    h, key = redacted(har(post(f"{B}/api/menu", {"café": "latte"}, 1)))
    d = play(h, [("POST", "/api/menu", J({unicodedata.normalize("NFD", "café"): "latte"}))], key=key)
    assert d["verdict"] == "matched", d["first_divergence"]


def test_readme_limits_names_background():
    readme = open(os.path.join(os.path.dirname(__file__), "..", "README.md"), encoding="utf-8").read()
    limits = readme.split("## Limits", 1)[1].split("\n## ", 1)[0]
    assert "--background" in limits
