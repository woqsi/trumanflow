"""Regression tests for QA round 1 (woqsi/ops#57, items 1-17) and contract amendments A1 / A1.3b (#55).
Synthetic tapes; no Chrome. Every secret and value here is made up."""

import json
import os
import socket
import subprocess
import sys

import pytest
from helpers import entry, har
from test_pass_rule import B, J, at, diff, get, post, redacted

from trumanflow.cli import main
from trumanflow.redact import redact_har
from trumanflow.replay_http import HTTPReplay
from trumanflow.scan import scan_har
from trumanflow.tape import Tape

HERE = os.path.dirname(__file__)


def xhr(path, s, body='{"s":[]}'):
    return get(f"{B}{path}", s, body, "XHR", "application/json")


def play(h, calls, key=None, **kw):
    t = Tape(h, key=key, **kw)
    for c in calls:
        m, u = c[0], c[1]
        body = c[2] if len(c) > 2 else None
        t.match(m, B + u, body, "application/json" if body else "", "XHR" if "/api/" in u else "Document")
    return diff(t, fail_on=("any",))


# ---- item 1: a poll between keystrokes doesn't break the chain, and doesn't make an order divergence -------------
def test_item1_poll_between_keystrokes():
    steps = [get(f"{B}/", 0)]
    for i, q in enumerate(["l", "la", "lap", "lapt", "lapto", "laptop"]):
        steps.append(xhr(f"/api/suggest?q={q}", 1 + i * 0.15))
        if q == "lap":
            steps.append(xhr("/api/poll", 1.4))
    steps += [xhr("/api/poll", 2.4), xhr("/api/poll", 3.4), get(f"{B}/next", 6)]
    d = play(har(*steps), [("GET", "/"), ("GET", "/api/suggest?q=laptop"), ("GET", "/api/poll"), ("GET", "/next")])
    assert d["verdict"] == "matched", d["first_divergence"]


# ---- item 2 and A1.3b: OAuth state and PKCE values the client made up --------------------------------------------
def test_item2_oauth_state_sent_by_the_client_is_generated():
    state, verifier = "Zx8Kq2Lm9Pw4Rt7Vy1Bn5Cd3Fg6Hj0Ks", "Lm9Pw4Rt7Vy1Bn5Cd3Fg6Hj0Ks2"
    raw = har(get(f"{B}/authorize?state={state}&code_challenge=Qw3Er5Ty7Ui9Op1As2Df4Gh6", 1),
              post(f"{B}/token", f"state={state}&code_verifier={verifier}&grant=x", 3, '{"token_type":"bearer"}',
                   "application/x-www-form-urlencoded"))
    h, key = redacted(raw)
    assert set(h["log"]["entries"][1]["_tfVolatile"]["body"]) == {"state", "code_verifier"}
    s2 = "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk"
    d = play(h, [("GET", f"/authorize?state={s2}&code_challenge=Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2"),
                 ("POST", "/token", f"state={s2}&code_verifier=Pp1Oo2Ii3Uu4Yy5Tt6Rr7Ee8Ww9&grant=x")], key=key)
    assert d["verdict"] == "matched", d["first_divergence"]


def test_a13b_math_random_in_a_write_body_is_generated():
    raw = har(post(f"{B}/api/log", {"r": "0.8263051497231", "event": "click"}, 1))
    h, key = redacted(raw)
    d = play(h, [("POST", "/api/log", J({"r": "0.1234567890123", "event": "click"}))], key=key)
    assert d["verdict"] == "matched" and {"field": "r", "reason": "generated"} in d["values_skipped"]


# ---- item 3 (A1.1): writes never fold ---------------------------------------------------------------------------
@pytest.mark.parametrize("method", ["DELETE", "POST"])
def test_item3_a_wrong_write_inside_a_fast_chain_is_caught(method):
    h = har(at(entry(method, f"{B}/api/item?id=1", rtype="Fetch", mime="application/json", body="{}"), 1))
    d = play(h, [(method, "/api/item?id=2"), (method, "/api/item?id=1")])
    assert d["verdict"] == "diverged" and d["off_script"] and not d["folded"]


# ---- item 4 (A1.2): a body field named like a cache-buster is data ------------------------------------------------
def test_item4_body_field_named_time_is_compared():
    h, key = redacted(har(post(f"{B}/book", {"day": "2026-12-09", "time": "09:00"}, 1)))
    d = play(h, [("POST", "/book", J({"day": "2026-12-09", "time": "15:00"}))], key=key)
    assert d["value_differences"][0]["fields"] == ["time"]


# ---- item 5 (A1.3): a typed random-looking value in a write body is compared --------------------------------------
@pytest.mark.parametrize("value,other", [
    ("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
    ("GIFT-7XQ2-M9KD-4PLA-ZT3W", "GIFT-8YR3-N0LE-5QMB-AU4X")])
def test_item5_typed_random_shape_is_compared(value, other):
    h, key = redacted(har(post(f"{B}/send", {"to": value}, 1)))
    assert play(h, [("POST", "/send", J({"to": other}))], key=key)["value_differences"]


# ---- item 6 (A1.4): a slot later today isn't "now" ---------------------------------------------------------------
def test_item6_same_day_slot_is_compared():
    h, key = redacted(har(post(f"{B}/slot", {"at": "2026-12-01T15:00:00Z"}, 1)))  # T0 is 10:00 that day
    assert play(h, [("POST", "/slot", J({"at": "2026-12-01T16:00:00Z"}))], key=key)["value_differences"]


# ---- item 7 (A1.5): a UUID shown in upper case is data -----------------------------------------------------------
def test_item7_uuid_case_insensitive_seen_check():
    up = "7F1C2B9E-4A7D-4C3E-9B2A-1D5E8F7A6C40"
    raw = har(xhr("/api/payees", 0, J({"payees": [up]})), post(f"{B}/pay", {"payee": up.lower()}, 2))
    h, key = redacted(raw)
    assert "_tfVolatile" not in h["log"]["entries"][1]
    d = play(h, [("GET", "/api/payees"), ("POST", "/pay", J({"payee": "0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d"}))],
             key=key)
    assert d["value_differences"]


# ---- item 8 (A1.6): a chain that comes back doesn't fold ----------------------------------------------------------
def test_item8_fast_pagination_returning_to_a_recorded_page_is_compared():
    h = har(get(f"{B}/list?page=1", 1), get(f"{B}/list?page=2", 5))
    t = Tape(h)
    for i, p in enumerate([1, 2, 3, 4, 5, 2]):
        t.match("GET", f"{B}/list?page={p}", resource_type="Document")
        t.calls[-1].t = 100 + i * 0.3
    d = diff(t, fail_on=("any",))
    assert not d["folded"] and len(d["off_script"]) == 3


# ---- items 9, 11, 17: redaction fidelity -------------------------------------------------------------------------
def test_item9_json_float_is_not_a_card():
    h, _ = redact_har(har(xhr("/api/score", 0, json.dumps({"score": 0.47635320869933495}))))
    assert json.loads(h["log"]["entries"][0]["response"]["content"]["text"])["score"] == 0.47635320869933495


def test_item11_author_is_not_a_secret():
    h, _ = redact_har(har(xhr("/api/q", 0, json.dumps({"author": "Oscar Wilde"})),
                          get(f"{B}/q", 1, "<p>by Oscar Wilde</p>")))
    assert "Oscar Wilde" in json.dumps(h)


@pytest.mark.parametrize("phone", ["+44 20 7946 0958", "+91 98765 43210", "+1-415-555-0134"])
def test_item17_international_phone_numbers_are_redacted(phone):
    h, _ = redact_har(har(get(f"{B}/me", 0, f"<p>Call me on {phone}</p>")))
    assert phone not in h["log"]["entries"][0]["response"]["content"]["text"]


# ---- item 10 (A1.7): personal names are hidden in the request only -------------------------------------------------
@pytest.mark.parametrize("field,value,shown", [("city", "Boston", "Hotels in Boston"),
                                               ("product_name", "laptop", "Results for laptop")])
def test_item10_personal_field_hidden_in_request_only(field, value, shown):
    raw = har(at(entry("POST", f"{B}/search", post=f"{field}={value}", body=f"<h1>{shown}</h1>"), 1))
    h, key = redacted(raw)
    e = h["log"]["entries"][0]
    assert value not in e["request"]["postData"]["text"] and shown in e["response"]["content"]["text"]
    d = play(h, [("POST", "/search", f"{field}={value}")], key=key)
    assert d["value_differences"] == []


def test_item10_credential_names_still_go_everywhere():
    raw = har(at(entry("POST", f"{B}/login", post="password=Zq8-not-real-71&api_key=Kq2Lm9Pw4Rt7Vy1Bn5",
                       body="<p>Zq8-not-real-71 Kq2Lm9Pw4Rt7Vy1Bn5</p>"), 1))
    h, _ = redacted(raw)
    assert "Zq8-not-real-71" not in json.dumps(h) and "Kq2Lm9Pw4Rt7Vy1Bn5" not in json.dumps(h)


# ---- items 12, 15: scan ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [{"author": "Oscar Wilde", "authorSlug": "oscar-wilde"},
                                  {"usage": {"prompt_tokens": 1234, "completion_tokens": 5678, "total_tokens": 6912}},
                                  {"score": 0.47635320869933495}])
def test_item12_scan_clean_json(body):
    assert scan_har(har(xhr("/api/x", 0, json.dumps(body))), min_severity="medium") == []


def test_item15_scan_reads_the_har_query_string_array():
    e = xhr("/api/x", 0)
    e["request"]["queryString"] = [{"name": "token", "value": "gh" "p_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"}]
    assert any("request.queryString" in f["where"] for f in scan_har(har(e)))


# ---- item 13: HTTP replay never drops a request, never writes a split header ------------------------------------------
def _raw(srv, request: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as s:
        s.sendall(request)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        return out


def test_item13_http_replay_robustness():
    e = get(f"{B}/", 0, "<p>home</p>")
    e["response"]["statusText"] = "Oké ✓"
    e["response"]["headers"] = [{"name": "Content-Type", "value": "text/html"}, {"name": "X-Name", "value": "Zoë ✓"},
                                {"name": "X-Bad", "value": "1\r\nSet-Cookie: evil=1"}]
    srv = HTTPReplay(Tape(har(e)), 0, B)
    srv.start()
    try:
        bad = _raw(srv, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n")
        assert bad.startswith(b"HTTP/1.1 502")
        ok = _raw(srv, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert ok.startswith(b"HTTP/1.1 200") and b"<p>home</p>" in ok and b"evil" not in ok
        assert any(x["severity"] == "error" for x in srv.errors) and any(x["severity"] == "warning" for x in srv.errors)
    finally:
        srv.stop()


# ---- item 14: malformed HAR shapes are input errors --------------------------------------------------------------
BROKEN = {
    "entries-not-list": {"log": {"entries": {"a": 1}}},
    "entry-is-string": {"log": {"entries": ["x"]}},
    "url-not-string": {"log": {"entries": [{"request": {"method": "GET", "url": 5},
                                            "response": {"status": 200, "headers": [], "content": {}}}]}},
    "headers-dict": {"log": {"entries": [{"request": {"method": "GET", "url": f"{B}/", "headers": {"a": "b"}},
                                          "response": {"status": 200, "headers": [], "content": {}}}]}},
    "status-not-int": {"log": {"entries": [{"request": {"method": "GET", "url": f"{B}/"},
                                            "response": {"status": "abc", "headers": [], "content": {}}}]}},
    "content-text-not-string": {"log": {"entries": [{"request": {"method": "GET", "url": f"{B}/"},
                                                     "response": {"status": 200, "headers": [], "content": {"text": 5}}}]}},
}


@pytest.mark.parametrize("case", sorted(BROKEN))
@pytest.mark.parametrize("cmd", ["scan", "redact", "run"])
def test_item14_malformed_har_exits_2(tmp_path, capsys, case, cmd):
    p = tmp_path / "bad.har"
    p.write_text(json.dumps(BROKEN[case]))
    argv = {"scan": ["scan", str(p)], "redact": ["redact", str(p), str(tmp_path / "o")],
            "run": ["run", str(p), "--mode", "http", "--", sys.executable, "-c", "pass"]}[cmd]
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and "internal error" not in err and len(err.strip().splitlines()) == 1


# ---- item 16: tracking parameters are listed as generated ----------------------------------------------------------
def test_item16_tracking_params_listed_in_values_skipped():
    d = play(har(get(f"{B}/l?utm_source=a&gclid=b&x=1", 0)), [("GET", "/l?utm_source=z&gclid=y&x=1")])
    skipped = {(s["field"], s["reason"]) for s in d["values_skipped"]}
    assert {("utm_source", "generated"), ("gclid", "generated")} <= skipped


def test_the_cli_still_runs_end_to_end(tmp_path):
    # a smoke test that the stricter HAR check accepts what the recorder and test helpers write
    p = tmp_path / "ok.har"
    p.write_text(json.dumps(har(get(f"{B}/", 0))))
    r = subprocess.run([sys.executable, "-m", "trumanflow", "scan", str(p)], capture_output=True, text=True,
                       env=dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src")))
    assert r.returncode == 0, r.stderr


# ---- A1.3c: OAuth names in a body count by name only with a random-looking value ----------------------------------
def test_a13c_state_in_an_address_form_is_data():
    h, key = redacted(har(post(f"{B}/address", {"street": "1 Main St", "city": "Austin", "state": "CA"}, 1)))
    assert "_tfVolatile" not in h["log"]["entries"][0]
    d = play(h, [("POST", "/address", J({"street": "1 Main St", "city": "Austin", "state": "NY"}))], key=key)
    assert d["value_differences"][0]["fields"] == ["state"]


# ---- A1.6b: only a chain whose last value comes back is left unfolded ------------------------------------------------
def test_a16b_chain_ending_on_a_new_value_folds_its_prefixes_and_not_a_typo():
    """#90: the agent's prefixes of laptop fold (the repeated `lap` too); its typo `lapx` is off-script."""
    t = Tape(har(get(f"{B}/s?q=laptop", 1)))
    for i, q in enumerate(["l", "la", "lap", "lapx", "lap", "lapt", "lapto", "laptop"]):
        t.match("GET", f"{B}/s?q={q}", resource_type="XHR")
        t.calls[-1].t = 100 + i * 0.2
    d = diff(t, fail_on=("any",))
    assert len(d["folded"]) == 6 and [o["url"].rsplit("=", 1)[1] for o in d["off_script"]] == ["lapx"]
    assert d["off_script"][0]["reason"] == "query"


def test_a16c_a_non_typing_chain_off_the_tape_is_off_script():
    """A1.6c (A2.5) closes A1.6b's gap: 3-4-5-2 isn't a typing chain, so 3, 4 and 5, not on the tape, are
    off-script, not folded."""
    t = Tape(har(get(f"{B}/list?page=2", 1)))
    for i, p in enumerate([3, 4, 5, 2]):
        t.match("GET", f"{B}/list?page={p}", resource_type="Document")
        t.calls[-1].t = 100 + i * 0.3
    d = diff(t)
    assert d["folded"] == [] and len(d["off_script"]) == 3


# ---- A1.3d: a base36 nonce in a write body is generated -------------------------------------------------------------
@pytest.mark.parametrize("value,generated", [("k3j9x0a1bq", True), ("Zx8Kq2Lm9Pw4Rt7Vy1Bn5Cd3Fg6Hj0Ks", True),
                                             ("CA", False), ("California", False), ("12345678", False)])
def test_a13d_random_looking_names_in_a_write_body(value, generated):
    h, key = redacted(har(post(f"{B}/pay", {"to": "acct-1", "nonce": value, "state": value}, 1)))
    vol = set((h["log"]["entries"][0].get("_tfVolatile") or {}).get("body") or [])
    assert (vol == {"nonce", "state"}) is generated and (not vol) is (not generated)
