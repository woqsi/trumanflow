"""The Fable 5.2 diff review of the A7.5 build (740b580..0a88756), each finding reproduced before it was fixed
(woqsi/ops#56). No Chrome."""

import copy
import json
import os
import time

import pytest
from helpers import entry, har
from test_pass_rule import B, J, at, get
from test_round1_regressions import xhr
from test_round7_regressions import edit, tape_dir

from trumanflow import values
from trumanflow.cli import safe_url
from trumanflow.diff import _convert_step, _ime_step
from trumanflow.har import load_har
from trumanflow.record import redact_into
from trumanflow.redact import Redactor, redact_har
from trumanflow.tape import Tape

TOKEN = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"  # made up


def _r(**kw):
    r = Redactor()
    for k, v in kw.get("secrets", {}).items():
        r.secrets[k] = v
    for k, v in kw.get("links", {}).items():
        r.url_personal[k] = v
    r._compile()
    return r


# ---- seal ------------------------------------------------------------------------------------------------------------
def test_s1_a_mark_keyed_comment_is_sealed(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), *[xhr(f"/api/s?city={v}", 3 + 0.2 * i)
                                                              for i, v in enumerate(["b", "bo", "bos", "bost"])]))

    def go(h):
        e = next(e for e in h["log"]["entries"] if e.get("_tfChain"))
        e["_tfChain"]["links"][0][1]["comment"] = "t"
    edit(folder, go)
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_s1_the_hars_own_comments_stay_free(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0)))
    edit(folder, lambda h: [h["log"]["entries"][0].update(comment="x"),
                            h["log"]["entries"][0]["request"].update(comment="y")])
    assert Tape.load(folder, key_file=key).seal == "ok"


def test_s2_redact_again_doesnt_launder_an_edited_background_mark(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), at(entry("POST", f"{B}/api/pay", post=J({"to": "x"}),
                                                                    post_mime="application/json", rtype="Fetch"), 2)))
    h = json.load(open(os.path.join(folder, "tape.har")))
    h["log"]["entries"][1].update(_tfBackground=True, _tfFrom="netlog")
    again = redact_into(h, {}, redact=True, key_file=key)
    assert "_tfBackground" not in again["log"]["entries"][1] and "_tfFrom" not in again["log"]["entries"][1]


def test_s3_no_string_digests_like_a_number():
    k = b"k" * 32
    assert values._entry_digest(k, {"_tfStart": 100.5}) != values._entry_digest(k, {"_tfStart": "n:100.5"})
    assert values._entry_digest(k, {"_tfStart": float("nan")}) != values._entry_digest(k, {"_tfStart": "nan"})
    assert values._entry_digest(k, {"time": 5}) == values._entry_digest(k, {"time": 5.0})


def test_s4_a_tuple_seals_like_the_list_it_becomes():
    k = b"k" * 32
    assert values._entry_digest(k, {"a": (1, "x")}) == values._entry_digest(k, {"a": [1, "x"]})


def test_s4_a_har_nested_thousands_deep_is_an_input_error(tmp_path):
    p = tmp_path / "deep.har"
    p.write_text('{"log":{"entries":[' + "[" * 5000 + "]" * 5000 + "]}}")
    with pytest.raises(ValueError):
        load_har(str(p))


# ---- redaction engine --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name,value,text", [
    ("account_name", "Zed Quux", '<a href="/p?x=1&account_name=Zed%20Quux">'),
    ("account", "Zed-Quux 77", '<a href="/p?x=1&account=Zed%2DQuux%2077">'),
    ("middle_name", "Quux", '<a href="/p?x=1&middle_name=Q%75ux">'),
    ("phone", "+91 98765 43210", 'location.href="/p?x=1&phone=%2B91%2098765%2043210"'),
])
def test_r1_a_name_an_entity_spelling_hides_on_a_deeper_layer_still_counts(name, value, text):
    r = _r(links={(name, value): "tfredacted-field-1"})
    out = r.scrub(text, personal=not text.startswith("location"))
    assert "tfredacted-field-1" in out and "Quux" not in out and "98765" not in out


def test_r2_a_secret_overlapping_an_email_shape_is_hidden_whole():
    r = _r(secrets={"Ab12+Cd34/Ef56==zz": "tfredacted-token-1"})
    out = r.scrub("to=Ab12%2BCd34%2FEf56%3D%3Dzz@database-primary.internal.example.io")
    assert "Ab12" not in out and "Cd34" not in out


@pytest.mark.parametrize("text,personal", [('{"help":"basic\\nfunctionality-x"}', True),
                                           ('{"rows":"123\\n456\\n7890"}', True),
                                           ("help=basic%0Afunctionality-x", True), ("rows=123%0A456%0A7890", True)])
def test_r3_a_decoded_control_character_isnt_whitespace_for_shapes(text, personal):
    assert _r().scrub(text, personal=personal) == text


def test_r3_a_numeric_secret_after_an_escape_in_a_script_is_code():
    r = _r(secrets={"472913": "tfredacted-field-3"})
    assert r.scrub("if(n%20472913){}", personal=False) == "if(n%20472913){}"
    assert "472913" not in r.scrub("<p>code%20472913</p>")  # in a page it's an echo


@pytest.mark.parametrize("spelling", ["&#0000000043;", "&#x000000002B;", "&#00043"])
def test_r4_entities_with_leading_zeros(spelling):
    r = _r(secrets={"Ab12+Cd34/Ef56": "tfredacted-token-1"})
    assert r.scrub(f"Ab12{spelling}Cd34/Ef56") == "tfredacted-token-1"


def test_r5_many_links_and_long_escape_runs_stay_fast():
    r = _r(links={("name", "Zed"): "tfredacted-field-1"})
    t0 = time.time()
    out = r.scrub("<a href='/p?x=1&amp;name=Zed'>a</a>" * 8000)
    assert "Zed" not in out and time.time() - t0 < 5
    t0 = time.time()
    _r().scrub("%25%25%25%2541" * 20000)
    _r().scrub("a" * 200000 + "@")
    assert time.time() - t0 < 5


# ---- G1, G4, G6 --------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("a,b", [("안녕 a", "안녕 치"), ("김-a", "김-치"), ("김1a", "김1치"), ("김a", "김치")])
def test_g1_latin_after_any_hangul_in_the_box_isnt_ime_input(a, b):
    assert not _ime_step(a, b) and not _convert_step(a, b)


def test_g4_a_literal_bracketed_name_is_compared():
    t = Tape(har(get(f"{B}/a", 0), xhr("/hours?time%5B0%5D=09%3A00&time%5B1%5D=17%3A00", 3)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/hours?time%5B0%5D=09%3A00&time%5B1%5D=23%3A00", resource_type="XHR")
    from test_pass_rule import diff
    assert diff(t, fail_on=("off-script",))["failed_on"] == ["off-script"]  # time[1] is compared, not generated


@pytest.mark.parametrize("nested", [f"go%3Ftoken%3D{TOKEN}", f"%3Ftoken%3D{TOKEN}", f"http://[::1/reset/{TOKEN}",
                                    f"%2Fapp%23%2Freset%2F{TOKEN}"])
def test_g6_more_nested_start_url_forms(nested, tmp_path):
    u = f"{B}/login?next={nested}"
    assert TOKEN[:12] not in safe_url(u)
    meta = {"start_url": u}
    redact_into(har(get(f"{B}/a", 0)), meta, redact=True, key_file=str(tmp_path / "k"))
    assert TOKEN[:12] not in meta["start_url"]


def test_g6_a_hash_router_reset_path_is_masked():
    assert TOKEN[:12] not in safe_url(f"{B}/#/reset/{TOKEN}")


def test_unused_imports_kept_honest():
    assert copy and redact_har


def test_s3_a_real_version_2_tape_from_740b580_is_resealed_keeping_its_marks(tmp_path):
    """tests/data/v2_sealed_tape.har was redacted and sealed by the 740b580 code (seal version 2); its key is a
    throwaway made for this fixture."""
    here = os.path.join(os.path.dirname(__file__), "fixtures")
    h = json.load(open(os.path.join(here, "v2_sealed_tape.har")))
    key_file = str(tmp_path / "k")
    open(key_file, "w").write(open(os.path.join(here, "v2_sealed_tape.key")).read())
    assert h["log"]["_tfSeal"]["v"] == 2
    marks = [e.get("_tfChain") for e in h["log"]["entries"]]
    m = {}
    again = redact_into(copy.deepcopy(h), m, redact=True, key_file=key_file)
    assert [e.get("_tfChain") for e in again["log"]["entries"]] == marks and sum(map(bool, marks)) == 3
    assert m["seal"]["v"] == 3
    edited = copy.deepcopy(h)
    edited["log"]["entries"][1]["_resourceType"] = "Ping"
    again = redact_into(edited, {}, redact=True, key_file=key_file)
    assert not any(e.get("_tfChain") for e in again["log"]["entries"])


# ---- second Fable pass over the fixes (0a88756..431d0e2) ---------------------------------------------------------------
@pytest.mark.parametrize("text,gone", [
    ('{"msg":"PIN:\\n4471"}', "4471"),
    ('{"keys":"live:\\nsk_' 'live_abcdefghijklmnopqrstuv"}', "abcdefghijklmnop"),
    ('{"jwt":"tok\\ney' 'JhbGciOiJIUzI1.ey' 'JzdWIiOiIxMjM0.abcdefgh1234"}', "ey" "JzdWIiOiIxMjM0"),
    ('{"h":"Bearer\\tabcdefghijkl1234567890"}', "abcdefghijkl1234567890"),
    ("h=Bearer%09abcdefghijkl1234567890", "abcdefghijkl1234567890"),
    ('{"mail":"Contacts:\\nzed.quux@corp-mail.io"}', "zed.quux"),
])
def test_p2_1_a_secret_right_after_a_json_escape_is_hidden(text, gone):
    r = _r(secrets={"4471": "tfredacted-field-9"})
    out = r.scrub(text)
    assert gone not in out and "Contacts:\\t" not in out


@pytest.mark.parametrize("secret,text", [
    ("hunter\tzed\nquux9", '{"pw":"hunter\\tzed\\nquux9"}'),
    ("12 Zed Road\nQuuxville", "addr=12%20Zed%20Road%0AQuuxville"),
    ("12 Zed Road\nQuuxville", '{"addr":"12 Zed Road\\nQuuxville"}'),
    ("Zed\tQuuxly", 'title="Zed&#9;Quuxly"'),
])
def test_p2_2_a_secret_holding_a_tab_or_newline_is_found_escaped(secret, text):
    out = _r(secrets={secret: "tfredacted-field-9"}).scrub(text)
    assert "tfredacted-field-9" in out and "Quux" not in out


def test_p2_2_a_multi_line_link_value_is_hidden():
    out = _r(links={("addr", "12 Zed Road\nQuuxville"): "tfredacted-field-1"}).scrub("/p?x=1&addr=12+Zed+Road%0AQuuxville")
    assert "Quuxville" not in out


@pytest.mark.parametrize("text,secret,shape", [
    ("card=4111%201111%201111%201111", "1111", "card"),
    ("p=%2B91%2098765%2043210", "43210", "phone"),
])
def test_p2_4_a_shape_holding_a_known_value_is_one_placeholder(text, secret, shape):
    r = _r(secrets={secret: "tfredacted-field-1"})
    out = r.scrub(text)
    assert out.endswith(f"tfredacted-{shape}-1") and "98765" not in out and "4111" not in out
    assert r.counts.get(shape) == 1


def test_p2_4_a_known_value_inside_a_bearer_token_counts_once():
    r = _r(secrets={"Zx9Yw8Vu7Ts6": "tfredacted-field-1"})
    out = r.scrub("Authorization%3A%20Bearer%20abcZx9Yw8Vu7Ts6xyz1234")
    assert "Zx9Yw8" not in out and r.counts.get("auth", 0) <= 1


@pytest.mark.parametrize("addr", ["xxxxx" + "q" * 65 + "@corp-mail.io", "zed+" + "t" * 70 + "@corp-mail.io",
                                  "first.middle." + "n" * 60 + ".zedquux@corp-mail.io", "zed@host." + "a" * 70])
def test_p2_5_a_long_email_is_hidden_whole(addr):
    out = _r().scrub(f"<p>mail {addr} now</p>")
    assert "qqqq" not in out and "tttt" not in out and "nnnn" not in out and "zed@" not in out


@pytest.mark.parametrize("a,b", [("김치 ta", "김치 た"), ("김치 たべ", "김치 食べ"), ("서울 beijing", "서울 北京"),
                                 ("김치 ka", "김치 か"), ("한국 nihao", "한국 你好"),
                                 ("BTS 가사 nihongo", "BTS 가사 日本語")])
def test_p2_6_kana_or_han_after_korean_and_a_space_is_still_ime_input(a, b):
    assert _ime_step(a, b) or _convert_step(a, b)


def test_p2_7_a_long_plain_link_value_is_hidden():
    v = "z" * 2059
    assert "zzzz" not in _r(links={("addr", v): "tfredacted-field-1"}).scrub("/p?addr=" + v)


@pytest.mark.parametrize("unit", ["x", "a1", "-", "a.", "1 ", "x=", "aaaa:", "1-"])
def test_r10_38_long_runs_redact_in_linear_time(unit, tmp_path):
    """QA r10_38: a 0.9 MB body of one letter took over 300 s to redact (JS literal, attribute, GraphQL argument and
    URL-credential patterns tried at every position of a long run)."""
    body = "<!doctype html><p>" + unit * (400000 // len(unit)) + "</p>"
    h = har(get(f"{B}/a", 0), at(entry("POST", f"{B}/otp", post='{"otp":"472913"}', post_mime="application/json",
                                       rtype="Fetch", body="{}"), 3),
            get(f"{B}/next", 5, body + "&#52;&#55;&#50;&#57;&#49;&#51;"))
    t0 = time.time()
    out = redact_into(h, {}, redact=True, key_file=str(tmp_path / "k"))
    assert time.time() - t0 < 10
    assert "&#52;&#55;&#50;" not in out["log"]["entries"][2]["response"]["content"]["text"]


# ---- third Fable pass over the fixes (431d0e2..9dd6d49) ----------------------------------------------------------------
@pytest.mark.parametrize("page", ['<script>window.__CFG={"2fa_secret":"JBSWY3DPEHPK3PXQ"};</script>',
                                  '<style>:root{--csrf-token: "Zq7731xxPlmN";}</style>',
                                  "<script>var 비밀번호_token='zedQuux7731pw'</script>",
                                  "<script>cfg={1apiKey:'zedQuux7731pw'}</script>"])
def test_p3_1_a_js_literal_name_not_at_a_word_start_is_still_read(page):
    h, _ = redact_har(har(get(f"{B}/a", 0, page)))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert not any(s in text for s in ("JBSWY3", "Zq7731", "zedQuux"))


@pytest.mark.parametrize("text", ["DATABASE_URL=Postgresql+psycopg2://zed:Quux7731pw@localhost:5432/app",
                                  "1.https://zed:Quux7731pw@localhost/x", "10.0.0.1-ftp://zed:Quux7731pw@10.0.0.2/",
                                  "MONGODB+srv://zed:Quux7731pw@127.0.0.1/db"])
def test_p3_2_url_credentials_after_any_scheme_run(text):
    assert "Quux7731" not in _r().scrub(text)


def test_p3_4_a_body_chrome_couldnt_read_is_unknown_not_empty():
    from trumanflow.tape import recorded_body
    e = entry("POST", f"{B}/upload", rtype="Fetch")
    e["request"].pop("postData", None)
    assert recorded_body(e) == {}
    e["_tfBodyUnread"] = True
    assert recorded_body(e) is None
    e = dict(entry("POST", f"{B}/b", rtype="Ping"), _tfFrom="netlog")
    e["request"].pop("postData", None)
    e["request"]["bodySize"] = 40
    assert recorded_body(e) is None


def test_p3_4_the_recorder_marks_an_unread_body(tmp_path):
    from trumanflow.har import build_har

    def req(rid, url, extra):
        r = {"url": url, "method": "POST", "headers": {"Content-Type": "multipart/form-data; boundary=x"}, **extra}
        return {"kind": "event", "sid": "s", "method": "Network.requestWillBeSent", "ts": 1.0,
                "params": {"requestId": rid, "request": r, "type": "Fetch", "timestamp": 1.0, "wallTime": 1.7e9}}

    def done(rid):
        return [{"kind": "event", "sid": "s", "method": "Network.responseReceived", "ts": 1.1,
                 "params": {"requestId": rid, "type": "Fetch", "timestamp": 1.1,
                            "response": {"status": 200, "headers": {}, "mimeType": "application/json"}}},
                {"kind": "event", "sid": "s", "method": "Network.loadingFinished", "ts": 1.2,
                 "params": {"requestId": rid, "timestamp": 1.2}}]
    lines = [req("1", f"{B}/upload", {"hasPostData": True}), *done("1"),
             {"kind": "postData", "sid": "s", "requestId": "1", "error": "No post data available"},
             req("2", f"{B}/form", {"hasPostData": True}), *done("2"),
             {"kind": "postData", "sid": "s", "requestId": "2", "postData": "a=1"},
             req("3", f"{B}/ping", {}), *done("3")]
    p = tmp_path / "cdp.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in lines))
    es = {e["request"]["url"].rsplit("/", 1)[1]: e for e in build_har(str(p))["log"]["entries"]}
    assert es["upload"].get("_tfBodyUnread") is True and "postData" not in es["upload"]["request"]
    assert "_tfBodyUnread" not in es["form"] and es["form"]["request"]["postData"]["text"] == "a=1"
    assert "_tfBodyUnread" not in es["ping"] and "_hasPostData" not in es["upload"]["request"]


def test_p3_5_6_many_emails_linear_and_numbered_in_reading_order():
    r = _r()
    assert r.scrub("zed@corp-mail.io, quux@corp-mail.io") == \
        "tfredacted-email-1@redacted.invalid, tfredacted-email-2@redacted.invalid"
    t0 = time.time()
    _r().scrub("".join(f"<li>user{i}@corp-mail.io</li>" for i in range(60000)))
    assert time.time() - t0 < 10


@pytest.mark.parametrize("text", ["- item\n-@zed.quux please review", "'-@angular.core'", "--@scope.pkg", "+@corp-mail.io"])
def test_p3_7_no_word_before_the_at_isnt_an_address(text):
    assert _r().scrub(text) == text


@pytest.mark.parametrize("text", ['{"rows":"100\\t200\\t3000"}', '{"c":"4111\\t1111\\t1111\\t1111"}',
                                  "p=%2B44%0920%097946%090958"])
def test_p3_8_tab_separated_numbers_arent_shapes(text):
    assert _r().scrub(text) == text


def test_p3_9_a_link_value_keeps_its_placeholder_over_an_equal_shape():
    assert _r(links={("e", "zed@corp-mail.io"): "tfredacted-field-1"}).scrub("/p?e=zed%40corp-mail.io") == \
        "/p?e=tfredacted-field-1"


def test_p3_12_halfwidth_hangul_is_hangul():
    assert not _ime_step("안녕 a", "안녕 ﾺ")


def test_redact_doesnt_seal_hand_added_marks_on_a_no_redact_tape(tmp_path):
    """A --no-redact tape (sealed since A7.5) edited by hand, then given to `redact`: its marks are kept only with a
    seal that verifies, like a redacted tape's (the S2 class, for tapes that weren't redacted)."""
    from trumanflow.tape import is_step
    beacon = dict(at(entry("POST", f"{B}/collect", rtype="Ping"), 1), _tfFrom="netlog")
    pay = at(entry("POST", f"{B}/api/pay", post=J({"to": "x"}), post_mime="application/json", rtype="Fetch"), 2)
    key = str(tmp_path / "k")
    raw = redact_into(har(get(f"{B}/a", 0), beacon, pay), {}, redact=False, key_file=key, fresh=True)
    kept = redact_into(copy.deepcopy(raw), {}, redact=True, key_file=key)
    assert kept["log"]["entries"][1].get("_tfFrom") == "netlog"  # untouched: its own marks stay
    raw["log"]["entries"][2]["_tfBackground"] = True
    out = redact_into(raw, {}, redact=True, key_file=key)
    assert "_tfBackground" not in out["log"]["entries"][2] and is_step(out["log"]["entries"][2])


def test_redact_drops_marks_on_a_har_from_elsewhere(tmp_path):
    e = dict(at(entry("POST", f"{B}/api/pay", post=J({"to": "x"}), post_mime="application/json", rtype="Fetch"), 2),
             _tfBackground=True, _tfBodyUnread=True)
    out = redact_into(har(get(f"{B}/a", 0), e), {}, redact=True, key_file=str(tmp_path / "k"))
    assert "_tfBackground" not in out["log"]["entries"][1] and "_tfBodyUnread" not in out["log"]["entries"][1]


# ---- fourth Fable pass (9dd6d49..a7a40a0) ------------------------------------------------------------------------------
def test_p4_1_a_v2_reseal_drops_a_mark_version_2_didnt_cover(tmp_path):
    here = os.path.join(os.path.dirname(__file__), "fixtures")
    h = json.load(open(os.path.join(here, "v2_sealed_tape.har")))
    key_file = str(tmp_path / "k")
    open(key_file, "w").write(open(os.path.join(here, "v2_sealed_tape.key")).read())
    i = next(i for i, e in enumerate(h["log"]["entries"]) if e["request"]["method"] == "GET" and i > 0)
    h["log"]["entries"][i]["_tfBodyUnread"] = True
    again = redact_into(h, {}, redact=True, key_file=key_file)
    assert "_tfBodyUnread" not in again["log"]["entries"][i]
    assert any(e.get("_tfChain") for e in again["log"]["entries"])  # the marks v2 covered are kept


@pytest.mark.parametrize("text", ["-@jane.doe@corp.io", "x --@jane.doe@corp.io", "write to .@jane.doe@corp.io now"])
def test_p4_2_a_skipped_match_doesnt_swallow_the_address_after_it(text):
    assert "jane.doe" not in _r().scrub(text)


@pytest.mark.parametrize("text,value", [("5:'abcd password:'madeupvalue99'", "madeupvalue99"),
                                        ("9-9:'abcd password:'madeupvalue91'", "madeupvalue91")])
def test_p4_3_a_letterless_name_doesnt_eat_the_next_literal(text, value):
    r = Redactor()
    r._collect_response_text(text, "text/html")
    assert value in r.secrets


@pytest.mark.parametrize("unit", ["x", "a1", "a.", "x=", "aaaa:", "a@", "-", "1 ", "a:"])
def test_r10_38_the_scan_is_linear_too(unit):
    """QA r10_38 through the CLI: after redaction, the scan's own copies of the same patterns (and its url-password
    shape on `a.a.a.`) took minutes on a 0.9 MB page."""
    from trumanflow.scan import scan_har
    t0 = time.time()
    scan_har(har(get(f"{B}/next", 5, "<!doctype html><p>" + unit * (400000 // len(unit)) + "</p>")))
    assert time.time() - t0 < 10


def test_the_scan_still_finds_what_it_found():
    from trumanflow.scan import scan_har
    page = ('<p>DATABASE_URL=postgresql://zed:Quux7731pw@localhost:5432/app mail zed.quux@corp-mail.io</p>'
            '<script>cfg={"2fa_secret":"JBSWY3DPEHPK3PXQ"}</script><input name="api_token" value="Zx9Yw8Vu7Ts6Rq5P">')
    kinds = {f["kind"] for f in scan_har(har(get(f"{B}/n", 5, page)))}
    assert {"email", "url-password", "secret-named"} <= kinds
