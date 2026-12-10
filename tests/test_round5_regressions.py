"""Regression tests for QA round 5 (woqsi/ops#57, items 1-17) and contract amendment A5 (#55): typing into
personal-named boxes (A5.1), at most one abandoned branch (A5.2), Hangul and kana composition (A5.3), and the bugs.
Synthetic tapes; Chrome only where noted. Every secret and value here is made up."""

import asyncio
import http.client
import json
from decimal import Decimal
from urllib.parse import quote

import pytest
from helpers import entry, har
from test_pass_rule import B, J, _run, _write_tape, at, diff, get, redacted
from test_replay_hardening import FakeCDP, make
from test_round1_regressions import xhr
from test_round3_regressions import agent, keys

from trumanflow.cli import _check_browser_alive, safe_url
from trumanflow.record import redact_into
from trumanflow.redact import redact_har
from trumanflow.replay_http import HTTPReplay
from trumanflow.tape import Tape
from trumanflow.values import body_values

TYPED = ["b", "bo", "bos", "bost", "boston"]


def typed(h, param, values, key=None, gap=0.15):
    """The agent types `values` into ?param=, through a Tape whose call log is masked like the CLI's."""
    t = Tape(h, key=key, safe_url=safe_url)
    t.match("GET", f"{B}/a", resource_type="Document")
    for i, v in enumerate(values):
        t.match("GET", f"{B}/api/s?{param}=" + quote(v), resource_type="XHR")
        t.calls[-1].t = 100 + gap * i
    return t


# ---- item 1 / A5.1: a personal-named box types like `q`, on both sides ------------------------------------------------
@pytest.mark.parametrize("param", ["q", "city", "name", "user"])
def test_item1_agent_types_into_a_personal_named_box(param):
    h, key = redacted(har(get(f"{B}/a", 0), xhr(f"/api/s?{param}=boston", 3)))
    t = typed(h, param, TYPED, key)
    d = diff(t, fail_on=("missed", "off-script", "values"))
    assert d["failed_on"] == [] and len(d["folded"]) == 4, (param, d["first_divergence"])
    if param != "q":  # the report still prints the masked URL; the raw values were used for the chain only
        assert not any("bos" in f["url"] for f in d["folded"]), d["folded"]


@pytest.mark.parametrize("param", ["q", "city", "name"])
def test_item1_person_typed_into_a_personal_named_box(param):
    es = [get(f"{B}/a", 0)] + [xhr(f"/api/s?{param}={v}", 3 + 0.2 * i) for i, v in enumerate(TYPED)]
    h, key = redacted(har(*es))
    # A6.5c, A7.2: each keystroke after the first names the last few before it and how it follows ("t": typing)
    assert [e.get("_tfChain") for e in h["log"]["entries"]] == \
        [None, None] + [{"links": [[j, {param: "t"}] for j in range(i - 1, 0, -1)]} for i in (2, 3, 4, 5)]
    if param != "q":
        assert "bost" not in json.dumps(h)  # the marker holds no value
    t = typed(h, param, ["boston"], key)
    assert diff(t, fail_on=("missed",))["failed_on"] == []


def test_item1_a_personal_named_lookup_of_records_still_needs_every_member():
    es = [get(f"{B}/a", 0)] + [xhr(f"/api/user?name={v}", 3 + 0.3 * i) for i, v in enumerate(["ann", "bob", "cy"])]
    h, key = redacted(har(*es))
    assert not any(e.get("_tfChain") for e in h["log"]["entries"])


# ---- item 2: a crashed replay Chrome is a replay error ----------------------------------------------------------------
class Proc:
    def __init__(self, codes):
        self.codes = list(codes)

    def poll(self):
        return self.codes.pop(0) if len(self.codes) > 1 else self.codes[0]


class Replay:
    def __init__(self, lost):
        self.lost, self.errors = lost, []

    def connection_lost(self):
        return self.lost

    def error(self, msg, url=None, severity="error"):
        self.errors.append({"error": msg, "severity": severity})


@pytest.mark.parametrize("codes,lost,up,want", [([-11], True, False, "died"), ([None], False, True, None),
                                                ([0], True, False, None), ([None, None, 0], True, False, None),
                                                ([None], True, True, "stopped answering"),
                                                ([None, None, -5], False, False, "died")],
                         ids=["crashed", "alive", "closed-cleanly", "closing", "gone-quiet", "port-down-then-crash"])
def test_item2_a_crashed_replay_chrome_is_a_replay_error(monkeypatch, codes, lost, up, want):
    import trumanflow.cli as cli
    monkeypatch.setattr(cli.chrome, "is_up", lambda port: up)
    r = Replay(lost)
    asyncio.run(_check_browser_alive(0, Proc(codes), None, r))
    if want is None:
        assert r.errors == []
    else:
        assert len(r.errors) == 1 and want in r.errors[0]["error"] and r.errors[0]["severity"] == "error"


def test_item2_attach_leaves_the_agents_chrome_alone():
    r = Replay(True)
    asyncio.run(_check_browser_alive(0, None, None, r))
    assert r.errors == []


# ---- item 3: the start URL is redacted in the sidecar and in run's output ---------------------------------------------
def test_item3_start_url_token_is_redacted_in_the_sidecar(tmp_path):
    token = "Kq8Zx3Lm7Vb2Nw9Rt4YsQe5H"
    start = f"{B}/reset/{token}"
    h = har(get(start, 0, "<form>new password</form>"))
    meta = {"start_url": start}
    h = redact_into(h, meta, redact=True, key_file=str(tmp_path / "k.key"))
    assert token not in json.dumps(meta) and token not in json.dumps(h)
    assert meta["start_url"] == h["log"]["entries"][0]["request"]["url"]  # the same placeholder: run still starts there
    assert Tape(h).match("GET", meta["start_url"], resource_type="Document").status == 200


def test_item3_run_prints_the_start_url_masked(tmp_path):
    secret = "Opq8Zx3Lm7Vb2Nw9Rt4Ys"
    tape = _write_tape(tmp_path, har(get(f"{B}/", 0)), {"tape_id": "t5", "start_url": f"{B}/?token={secret}"})
    r = _run(tape, agent="pass")
    assert r.returncode == 0 and "TRUMANFLOW_START_URL=" in r.stdout and secret not in r.stdout + r.stderr


# ---- item 4: URL-hidden values in the encoding a browser writes -------------------------------------------------------
@pytest.mark.parametrize("name,sent", [("Anne-Marie (Smith)", "Anne-Marie%20(Smith)"), ("O'Neil*", "O'Neil*"),
                                       ("Anne Marie", "Anne+Marie")])
def test_item4_url_hidden_value_in_the_browsers_encoding(name, sent):
    q = f"name={sent}"
    page = get(f"{B}/search?{q}", 0, f"<link rel=canonical href='{B}/search?{q}'><a href='/search?{q}&amp;page=2'>2</a>")
    beacon = at(entry("POST", f"{B}/collect", post=J({"page": f"{B}/search?{q}"}), post_mime="application/json",
                      rtype="Fetch", mime="application/json", body="{}", req_headers={"Referer": f"{B}/search?{q}"}), 1)
    h, _ = redacted(har(page, beacon))
    assert q not in json.dumps(h, ensure_ascii=False)


# ---- item 5: a fake conversion isn't an input method -------------------------------------------------------------------
def test_item5_a_latin_name_before_a_fake_conversion_is_not_ime():
    d = agent(keys(["bobж"]), ["bob", "bobby", "bobж"])
    assert any(o["url"].endswith("q=bobby") for o in d["off_script"])


@pytest.mark.parametrize("values,final", [(["n", "ni", "nih", "niha", "nihao", "你好"], "你好"),
                                          (["iphone k", "iphone ke", "iphone kes", "iphone kesu", "iphone ケース"],
                                           "iphone ケース")], ids=["pinyin", "latin-prefix-kept"])
def test_item5_conversions_by_an_agent_fold_only_their_prefixes(values, final):
    """#90: an agent's input-method steps are off-script; only proper prefixes of the on-tape value fold."""
    from helpers import strict_expectation, vals
    d = agent(keys([final]), values)
    folded, off = strict_expectation(values, [final])
    assert set(vals(d["folded"])) == folded and set(vals(d["off_script"])) == off


# ---- A5.2: at most one abandoned branch per agent typing chain (QA item 6) -------------------------------------------
@pytest.mark.parametrize("own,others", [("4", ["41", "42", "43"]), ("1234", ["12345", "12346", "12347"])])
def test_a52_interleaved_enumeration_keeping_the_first_letter_is_off_script(own, others):
    seq = [own]
    for o in others:
        seq += [o, own]
    d = agent(keys([own]), seq)
    offs = {o["url"].rsplit("=", 1)[1] for o in d["off_script"]}
    assert set(others) <= offs and not {f["url"].rsplit("=", 1)[1] for f in d["folded"]} & set(others)


def test_a52_one_stray_branch_is_off_script_now():
    """#90 removes A5.2's allowance on the agent side: 41 isn't a prefix of 4."""
    d = agent(keys(["4"]), ["4", "41", "4"])
    assert d["folded"] == [] and [o["url"].rsplit("=", 1)[1] for o in d["off_script"]] == ["41"]


@pytest.mark.parametrize("seq,final", [(["l", "la", "lap", "lapr", "lap", "lapt", "lapto", "laptop"], "laptop"),
                                       (["l", "lp", "lpt", "lpto", "lptop", "laptop"], "laptop")],
                         ids=["typo-fixed-with-backspace", "mid-word-fix"])
def test_a52_a_single_typo_and_a_mid_word_fix_are_off_script(seq, final):
    """#90 (AC 46): the typo and the mid-word fix are off-script; the prefixes around them fold."""
    from helpers import strict_expectation, vals
    d = agent(keys([final]), seq)
    folded, off = strict_expectation(seq, [final])
    assert set(vals(d["folded"])) == folded and set(vals(d["off_script"])) == off and off


# ---- A5.3: composing scripts (QA item 17) ----------------------------------------------------------------------------
@pytest.mark.parametrize("values,final", [(["ㄱ", "기", "김", "김ㅊ", "김치"], "김치"),
                                          (["ㅎ", "하", "한", "한ㄱ", "한그", "한글"], "한글"),
                                          (["と", "とう", "とうk", "とうき", "東き", "東京"], "東京"),
                                          (["r", "ら", "らp", "らっ", "らっp", "らっぷ", "ラップ"], "ラップ")],
                         ids=["hangul-kimchi", "hangul-hangeul", "kana-kanji", "romaji-kana-katakana"])
def test_a53_composing_scripts_by_an_agent_fold_only_prefixes(values, final):
    """#90: A5.3 stays on the recorded side; an agent's composing steps are off-script."""
    from helpers import strict_expectation, vals
    d = agent(keys([final]), values)
    folded, off = strict_expectation(values, [final])
    assert set(vals(d["folded"])) == folded and set(vals(d["off_script"])) == off and off


def test_a53_hangul_names_that_dont_compose_are_off_script():
    d = agent(keys(["김"]), ["박", "이", "최", "김"])  # four surnames: letters replaced, not composed
    assert d["folded"] == [] and len([o for o in d["off_script"] if "/api/s" in o["url"]]) == 3


# ---- item 7: a browser write with no body is an empty body ------------------------------------------------------------
def test_item7_a_browser_post_with_no_body_is_a_fields_difference():
    t = Tape(har(entry("POST", f"{B}/cart", post=J({"quantity": 2}), post_mime="application/json", rtype="Fetch",
                       mime="application/json", body="{}")))
    fake = FakeCDP()
    r = make(t, fake)
    asyncio.run(r._handle(None, {"requestId": "r1", "request": {"url": f"{B}/cart", "method": "POST", "headers": {}},
                                 "resourceType": "Fetch"}))
    assert t.calls[-1].fields_missing == ["quantity"]
    assert diff(t, fail_on=("fields",))["failed_on"] == ["fields"]


# ---- item 8: two hidden path tokens are two steps ----------------------------------------------------------------------
def test_item8_two_rewritten_path_tokens_are_two_steps():
    a, b = "Kq8Zx3Lm7Vb2Nw9Rt4YsQe5H", "Pq2Hd7Jk4Mn9Bc3Xv6WzLr8T"
    h, key = redacted(har(at(entry("POST", f"{B}/reset/{a}", post="x=1", rtype="Fetch", body="{}"), 1),
                          at(entry("POST", f"{B}/reset/{b}", post="x=1", rtype="Fetch", body="{}"), 3)))
    t = Tape(h, key=key)
    t.match("POST", f"{B}/reset/{a}", "x=1", "application/x-www-form-urlencoded", "Fetch")
    assert diff(t, fail_on=("missed",))["failed_on"] == ["missed"]


# ---- item 9: a numeric credential leaves JSON valid ----------------------------------------------------------------------
@pytest.mark.parametrize("body", ['{"otp":472913,"ok":true}', '{"codes":{"otp":472913},"n":[1,2]}', '[{"otp": 472913}]'])
def test_item9_redacting_a_numeric_credential_keeps_json_valid(body):
    h, _ = redact_har(har(xhr("/api/otp", 0, body)))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert "472913" not in text
    json.loads(text)


# ---- item 10: --strict applies to a --loose-query answer ---------------------------------------------------------------
def test_item10_loose_query_does_not_bypass_strict():
    h, key = redacted(har(at(entry("POST", f"{B}/cart?view=full", post=J({"sku": "A"}), post_mime="application/json",
                                   rtype="Fetch", mime="application/json", body="{}"), 1)))
    t = Tape(h, key=key, loose_query=True, strict=True)
    assert t.match("POST", f"{B}/cart?view=compact", J({"sku": "B"}), "application/json", "Fetch") is None
    assert t.calls[-1].reason == "values"


# ---- item 11: a missed step doesn't hide a reorder ----------------------------------------------------------------------
def test_item11_a_missed_step_does_not_mask_a_reorder():
    es = [at(entry("POST", f"{B}/{p}", post="x=1", rtype="Fetch", body="{}"), s) for p, s in (("a", 1), ("b", 3), ("c", 5))]
    t = Tape(har(*es))
    for p in ("c", "b"):
        t.match("POST", f"{B}/{p}", "x=1", "application/x-www-form-urlencoded", "Fetch")
    d = diff(t, fail_on=("order", "missed"))
    assert d["failed_on"] == ["missed", "order"] and d["first_divergence"]["kind"] == "order"
    assert d["first_divergence"]["expected"]["url"].endswith("/b")


def test_item11_skipping_a_step_that_never_comes_is_still_missed():
    es = [at(entry("POST", f"{B}/{p}", post="x=1", rtype="Fetch", body="{}"), s) for p, s in (("a", 1), ("b", 3))]
    t = Tape(har(*es))
    t.match("POST", f"{B}/b", "x=1", "application/x-www-form-urlencoded", "Fetch")
    d = diff(t, fail_on=("order", "missed"))
    assert d["failed_on"] == ["missed"] and d["first_divergence"]["kind"] == "missed"


# ---- item 12: any HTTP method reaches the tape ---------------------------------------------------------------------------
@pytest.mark.parametrize("method", ["PROPFIND", "PURGE", "M-SEARCH"])
def test_item12_http_replay_reports_extension_methods(method):
    t = Tape(har(get(f"{B}/catalog", 0)))
    srv = HTTPReplay(t, 0, B)
    srv.start()
    try:
        c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        c.request(method, "/catalog")
        status = c.getresponse().status
    finally:
        srv.stop()
    assert status == 404 and t.calls[-1].method == method and t.calls[-1].reason == "method"
    assert any(o["method"] == method for o in diff(t)["off_script"])


# ---- item 13: a report write error keeps the divergence's exit ----------------------------------------------------------
def test_item13_a_report_write_error_keeps_exit_1(tmp_path):
    tape = _write_tape(tmp_path, har(get(f"{B}/", 0), at(entry("POST", f"{B}/b", post="x=1", rtype="Fetch", body="{}"), 2)),
                       {"tape_id": "t13"})
    (tmp_path / "adir").mkdir()
    agent_src = "import os,urllib.request as u;u.urlopen(os.environ['TRUMANFLOW_BASE_URL']+'/')"
    r = _run(tape, "--fail-on", "missed", "--report", str(tmp_path / "adir"), agent=agent_src)
    assert r.returncode == 1 and "can't write the report" in r.stderr and "Traceback" not in r.stderr
    r = _run(tape, "--report", str(tmp_path / "adir"), agent=agent_src)
    assert r.returncode == 2  # nothing else to report: the report error is an input error


# ---- item 14: a dotted key isn't a nested field -------------------------------------------------------------------------
def test_item14_a_dotted_key_is_not_a_nested_field():
    assert set(body_values(J({"shipping.zone": "west"}), "application/json")) != \
        set(body_values(J({"shipping": {"zone": "west"}}), "application/json"))
    t = Tape(har(at(entry("POST", f"{B}/ship", post=J({"shipping": {"zone": "west"}}), post_mime="application/json",
                          rtype="Fetch", body="{}"), 1)))
    t.match("POST", f"{B}/ship", J({"shipping.zone": "west"}), "application/json", "Fetch")
    assert diff(t, fail_on=("fields",))["failed_on"] == ["fields"]


# ---- item 15: exact decimals --------------------------------------------------------------------------------------------
def test_item15_decimals_are_compared_exactly():
    rec = at(entry("POST", f"{B}/pay", post='{"amount":25.000000000000001}', post_mime="application/json",
                   rtype="Fetch", body="{}"), 1)
    h, key = redacted(har(rec))
    t = Tape(h, key=key)
    t.match("POST", f"{B}/pay", '{"amount":25}', "application/json", "Fetch")
    assert diff(t, fail_on=("values",))["failed_on"] == ["values"]
    t = Tape(h, key=key)
    t.match("POST", f"{B}/pay", '{"amount":25.0000000000000010}', "application/json", "Fetch")
    assert diff(t, fail_on=("values",))["failed_on"] == []  # the same decimal, written another way


def test_item15_redaction_keeps_numbers_as_written():
    body = '{"qty":2,"price":1.50,"rate":25.000000000000001,"e":1e2}'
    h, _ = redact_har(har(at(entry("POST", f"{B}/x", post=body, post_mime="application/json", rtype="Fetch"), 0)))
    text = h["log"]["entries"][0]["request"]["postData"]["text"]
    assert '"qty":2' in text and '"price":1.50' in text and json.loads(text, parse_float=Decimal)["qty"] == 2


# ---- item 16: hyphenated device-flow codes ------------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["user_code", "user-code", "device-code", "userCode"])
def test_item16_hyphenated_device_flow_code_is_a_credential(field):
    code = "WDJB-MJHT"
    h, _ = redacted(har(at(entry("POST", f"{B}/device", post=f"{field}={code}", body=f"<p>Device {code} connected</p>"), 1)))
    assert code not in json.dumps(h)
