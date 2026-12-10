"""Regression tests for QA round 6 (woqsi/ops#57, items 1-16) and amendment A6.5 (#55): chain marks that only
record typing steps (A6.5c), same-sound kana (A6.5a), Korean key by key and 々 (A6.5b), and the bugs. Synthetic
tapes; Chrome only where marked. Every secret and value here is made up."""

import asyncio
import base64
import copy
import json
import os
import re
import subprocess
import sys
import urllib.request

import pytest
from helpers import entry, har
from test_pass_rule import HERE, B, J, _run, _write_tape, at, diff, get, redacted
from test_replay_hardening import needs_chrome
from test_round1_regressions import xhr
from test_round3_regressions import agent, keys

from trumanflow.cli import safe_start_url, safe_url
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import canonical, field_arg, last_key, last_name

TYPED = ["b", "bo", "bos", "bost", "boston"]


def city_tape(*extra, param="city", gap=0.2):
    es = [get(f"{B}/a", 0)] + [xhr(f"/api/s?{param}={v}", 3 + gap * i) for i, v in enumerate(TYPED)] + list(extra)
    return redacted(har(*es))


def fill(h, key, *calls, **kw):
    t = Tape(h, key=key, **kw)
    t.match("GET", f"{B}/a", resource_type="Document")
    for c in calls:
        t.match(*c) if isinstance(c, tuple) else t.match("GET", B + c, resource_type="XHR")
    return t


# ---- items 1, 2, 3, 8, 16 / A6.5c: chain marks only record typing steps ----------------------------------------------
def test_item1_a_forged_chain_mark_makes_nothing_optional():
    book = at(entry("POST", f"{B}/api/book", post=J({"room": 2}), post_mime="application/json", rtype="Fetch",
                    body="{}"), 5)
    h, key = city_tape(book, xhr("/api/account?id=7", 5.5))
    es = h["log"]["entries"]
    mark = next(e["_tfChain"] for e in es if e.get("_tfChain"))
    for e in es[-2:]:
        e["_tfChain"] = copy.deepcopy(mark)
    d = diff(fill(h, key, "/api/s?city=boston"), fail_on=("missed",))
    assert {m["url"].split(B)[1] for m in d["missed"]} == {"/api/book", "/api/account?id=7"}


def test_item2_placeholders_that_prefix_each_other_are_not_typing():
    reads = [("/api/s?city=ann", 3.0)] + [(f"/avatar?user=u{i}", 3.1 + 0.1 * i) for i in range(1, 9)] + \
        [("/api/s?city=bob", 4.0), ("/api/s?city=ann", 4.5)]
    h, key = redacted(har(get(f"{B}/a", 0), *[xhr(p, s) for p, s in reads]))
    urls = [e["request"]["url"] for e in h["log"]["entries"]]
    assert any(u.endswith("city=tfredacted-field-1") for u in urls) and any(u.endswith("-10") for u in urls)
    t = fill(h, key, *[p for p, _ in reads if "city=bob" not in p])
    assert any("city=" in m["url"] for m in diff(t, fail_on=("missed",))["missed"])


@pytest.mark.parametrize("param", ["q", "city"])
def test_item3_ignore_param_on_a_counter_applies_to_hidden_values(param):
    es = [get(f"{B}/a", 0)] + [xhr(f"/api/s?{param}={v}&n={i}", 3 + 0.2 * i) for i, v in enumerate(TYPED)]
    h, key = redacted(har(*es))
    t = fill(h, key, f"/api/s?{param}=boston&n=4", ignore_params=("n",))
    assert diff(t, fail_on=("missed",))["failed_on"] == []


@pytest.mark.parametrize("param", ["q", "city"])
def test_item3_background_write_between_keystrokes_applies_to_hidden_values(param):
    es = [get(f"{B}/a", 0)]
    for i, v in enumerate(TYPED):
        es.append(xhr(f"/api/s?{param}={v}", 3 + 0.3 * i))
        es.append(at(entry("POST", f"{B}/analytics", post="e=key", rtype="Fetch", body="{}"), 3.1 + 0.3 * i))
    h, key = redacted(har(*es))
    t = fill(h, key, f"/api/s?{param}=boston", background="/analytics")
    assert diff(t, fail_on=("missed",))["failed_on"] == []


def test_item8_re_redacting_keeps_the_chain_and_serves_its_end():
    h, key = city_tape()
    h2, _ = redact_har(copy.deepcopy(h))  # a second pass, without the first key
    assert [e.get("_tfChain") for e in h2["log"]["entries"]] == [e.get("_tfChain") for e in h["log"]["entries"]]
    t = fill(h2, None, "/api/s?city=boston")
    assert diff(t, fail_on=("missed", "off-script"))["failed_on"] == []


def _sealed_city(tmp_path, mark):
    h, key = city_tape()
    from trumanflow.values import seal
    meta = {"tape_id": "t16"}
    h["log"]["_tfTapeId"] = "t16"
    seal(key, h, meta)
    h["log"]["entries"][2]["_tfChain"] = mark
    tape = _write_tape(tmp_path, h, meta)
    (tmp_path / "k").write_text(key.hex())
    return tape, str(tmp_path / "k")


SRC_A = "import os,urllib.request as u;u.urlopen(os.environ['TRUMANFLOW_BASE_URL']+'/a')"


@pytest.mark.parametrize("junk", ["x", -1, [], {"prev": "0", "rel": {}}, {"links": [["0", {"city": "t"}]]},
                                  {"links": [[2, {"city": "yes"}]]}, {"id": "zz", "index": 99999, "typing": "yes"}])
def test_item16_a_malformed_chain_mark_is_an_input_error(junk, tmp_path):
    tape, key = _sealed_city(tmp_path, junk)
    r = _run(tape, "--key-file", key, "--fail-on", "missed", agent=SRC_A)
    assert r.returncode == 2 and "_tfChain" in r.stderr and "Traceback" not in r.stderr


@pytest.mark.parametrize("mark", [{"links": [[0, {"city": "t"}]]}, {"prev": 1, "rel": {"city": "t"}}])
def test_item16_a_well_formed_forged_mark_breaks_the_seal(mark, tmp_path):
    """A7.1: a hand-written mark in either shape (this build's links, or round 6's prev/rel) is a tape change."""
    tape, key = _sealed_city(tmp_path, mark)
    r = _run(tape, "--key-file", key, "--fail-on", "missed", agent=SRC_A)
    # A7.5: a broken seal under any --fail-on exits 2 (it was 1 before A7.5)
    assert r.returncode == 2 and "changed since it was sealed" in r.stderr and "Traceback" not in r.stderr
    r = _run(tape, "--fail-on", "missed", agent=SRC_A, env={"TRUMANFLOW_KEY_DIR": str(tmp_path / "none")})
    assert r.returncode == 1 and "seal not checked" in r.stderr and "Traceback" not in r.stderr


# ---- item 4 / A6.5b: Korean key by key, and 々 ------------------------------------------------------------------------
@pytest.mark.parametrize("values,final", [(["ㅈ", "저", "전", "전ㅎ", "전호", "전화"], "전화"),
                                          (["ㅁ", "마", "만", "많", "많ㄷ", "많다"], "많다"),
                                          (["ㄱ", "기", "김", "김ㅊ", "김치", "김침", "김치"], "김치"),
                                          (["ひ", "ひと", "人", "人々"], "人々")],
                         ids=["compound-vowel", "compound-final", "jamo-backspace", "iteration-mark"])
def test_item4_korean_and_japanese_by_an_agent_fold_only_prefixes(values, final):
    """#90: A6.5b stays on the recorded side; an agent's jamo and kana steps fold only as prefixes."""
    from helpers import strict_expectation, vals
    d = agent(keys([final]), values)
    folded, off = strict_expectation(values, [final])
    assert set(vals(d["folded"])) == folded and set(vals(d["off_script"])) == off


def test_item4_jamo_enumeration_is_still_off_script():
    d = agent(keys(["김"]), ["ㄱ", "기", "깁", "기", "길", "기", "긱", "기", "김"])
    assert len({f["url"] for f in d["folded"]} & {f"{B}/api/s?q={x}" for x in ("깁", "길", "긱")}) <= 1
    assert d["off_script"]


# ---- item 5: an insert in the middle, deleted again, is an abandoned branch ------------------------------------------
def test_item5_enumeration_by_inserting_in_the_middle_is_off_script():
    d = agent(keys(["1234"]), ["1234", "12034", "1234", "12134", "1234", "12234", "1234"])
    assert not {"12034", "12134", "12234"} & {f["url"].rsplit("=", 1)[1] for f in d["folded"]}


# ---- item 6 / A6.5a: kana -> kana only with the same sounds ----------------------------------------------------------
@pytest.mark.parametrize("values,others", [(["さ", "さと", "さとみ", "さとこ", "さとう"], {"さとみ", "さとこ"}),
                                           (["さとう", "すずき", "たなか", "東京"], {"さとう", "すずき", "たなか"})])
def test_item6_kana_for_other_kana_is_not_composing(values, others):
    from urllib.parse import unquote
    d = agent(keys([values[-1]]), values)
    assert not others & {unquote(f["url"].rsplit("=", 1)[1]) for f in d["folded"]}
    assert others <= {unquote(o["url"].rsplit("=", 1)[1]) for o in d["off_script"]}


@pytest.mark.parametrize("values", [["て", "てす", "てすと", "テスト"], ["て", "てす", "てすと", "ﾃｽﾄ"]])
def test_item6_same_sound_kana_by_an_agent_folds_only_prefixes(values):
    """#90: hiragana -> katakana is A6.5a on the recorded side; by an agent, only prefixes fold."""
    from helpers import strict_expectation, vals
    d = agent(keys([values[-1]]), values)
    folded, off = strict_expectation(values, [values[-1]])
    assert set(vals(d["folded"])) == folded and set(vals(d["off_script"])) == off


# ---- item 7: URL-hidden values found by decoding ---------------------------------------------------------------------
@pytest.mark.parametrize("name,echo", [("José Müller", "Jos%c3%a9+M%c3%bcller"),
                                       ("Anne-Marie (Smith)", "%2Fsearch%3Fname%3DAnne-Marie%2520(Smith)"),
                                       ("O'Neil* (Smith)", "O%27Neil*+%28Smith%29"),
                                       ("O'Neil* (Smith)", "O%27Neil*%20(Smith)"),
                                       ("Sean O'Brien", "Sean%20O'Brien")])
def test_item7_url_hidden_value_in_any_encoding(name, echo):
    from urllib.parse import quote
    link = f"/x?next={echo}" if echo.startswith("%2F") else f"/search?name={echo}"
    page = get(f"{B}/search?name={quote(name)}", 0, f'<a href="{link}">x</a><p>results</p>')
    h, _ = redacted(har(page))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert echo not in text and "tfredacted-field-" in text


def test_item7_other_values_and_names_stay():
    page = get(f"{B}/search?name=Ann", 0, "<a href='/search?name=Bob'>b</a><a href='/search?q=Ann'>q</a>")
    h, _ = redacted(har(page))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert "name=Bob" in text and "q=Ann" in text


# ---- item 9: a crash under `trumanflow browser` is a replay error ----------------------------------------------------
@needs_chrome
@pytest.mark.parametrize("when", ["mid-run", "while-opening-the-start-url"])
def test_item9_a_crash_under_the_browser_command_exits_3(when):
    import websockets
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"), PYTHONUNBUFFERED="1")
    p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", os.path.join(HERE, "..", "examples",
                          "quotes-toscrape", "tape"), "--headless"], env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    try:
        port = None
        for _ in range(200):
            line = p.stdout.readline() or ""
            m = re.search(r"CDP endpoint: http://127\.0\.0\.1:(\d+)", line)
            port = int(m.group(1)) if m else port
            if port and (when != "mid-run" or "Ctrl+C" in line):  # crash at once, or once the start page opened
                break
        assert port

        async def crash():
            ws = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version"))["webSocketDebuggerUrl"]
            async with websockets.connect(ws) as c:
                await c.send(json.dumps({"id": 1, "method": "Browser.crash"}))
                try:
                    await asyncio.wait_for(c.recv(), 3)
                except Exception:  # noqa: BLE001
                    pass
        asyncio.run(crash())
        out, err = p.communicate(timeout=60)
    finally:
        if p.poll() is None:
            p.kill()
    assert p.returncode == 3 and "died during the run" in out, out[-400:] + err[-400:]


# ---- item 10: printed start URLs and report URLs mask a path token ---------------------------------------------------
def test_item10_start_urls_and_report_urls_mask_a_path_token():
    tok = "rst916a8764edfd37af81875644936a"
    for u in (f"{B}/reset/{tok}", f"{B}/magic/{tok}?email=ann@example.org&next=/home"):
        assert tok not in safe_start_url(u) and "ann@example.org" not in safe_start_url(u)
        assert tok not in safe_url(u)
    assert safe_start_url(f"{B}/reset/password") == f"{B}/reset/password"


# ---- item 11: an = in a parameter name -------------------------------------------------------------------------------
def test_item11_an_equals_sign_in_a_parameter_name_does_not_crash_redaction():
    h, _ = redact_har(har(get(f"{B}/search?user%3Dname=Alice", 0, "<a href='/search?user=name=Alice'>x</a>")))
    assert h["log"]["_trumanflowRedacted"]


# ---- item 12: numeric credentials in more shapes ---------------------------------------------------------------------
@pytest.mark.parametrize("body,enc", [('{"otp":4.72913e5}', None), ('{"hint":"enter [472913]","otp":472913}', None),
                                      ('{"otp":472913,"ok":true}', "base64"), ('{"otp":472913,"n":1.50}', None)])
def test_item12_numeric_credentials_are_redacted_and_json_stays_valid(body, enc):
    text = base64.b64encode(body.encode()).decode() if enc else body
    e = get(f"{B}/api/otp", 0, text, "Fetch", "application/json")
    if enc:
        e["response"]["content"]["encoding"] = enc
    h, _ = redact_har(har(e))
    out = h["log"]["entries"][0]["response"]["content"]["text"]
    out = base64.b64decode(out).decode() if enc else out
    assert "472913" not in out and "4.72913e5" not in out
    obj = json.loads(out)
    if '"n":1.50' in body:
        assert '"n":1.50' in out and obj["n"] == 1.5


# ---- item 13: decimals past 28 digits --------------------------------------------------------------------------------
def test_item13_numbers_beyond_28_digits_compare_exactly():
    assert canonical("25.0000000000000000000000000001") != canonical("25")
    assert canonical("25.00000000000000000000000000010") == canonical("25.0000000000000000000000000001")
    assert canonical(12345678901234567890123456789012) == canonical("12345678901234567890123456789012")


# ---- item 14: literal dotted keys ------------------------------------------------------------------------------------
def test_item14_literal_dotted_keys_by_name_and_on_the_command_line():
    assert last_name('["meta.request_id"]') == "request_id" and last_key('a["b.c"]') == "b.c"
    assert last_name("user.items[0].sku") == "sku"
    assert field_arg("[shipping.zone]") == '["shipping.zone"]' and field_arg("items[0].sku") == "items[0].sku"
    assert field_arg('["shipping.zone"]') == '["shipping.zone"]'


def test_item14_generated_names_apply_to_a_dotted_key():
    rec = at(entry("POST", f"{B}/ship", post=J({"meta.request_id": "r-8f1c2a9e"}), post_mime="application/json",
                   rtype="Fetch", body="{}"), 1)
    h, key = redacted(har(rec))
    t = Tape(h, key=key)
    t.match("POST", f"{B}/ship", J({"meta.request_id": "r-77ab01cd"}), "application/json", "Fetch")
    assert diff(t, fail_on=("values",))["failed_on"] == []


def test_item14_redact_field_on_a_dotted_key_is_removed_everywhere():
    rec = at(entry("POST", f"{B}/save", post=J({"a": {"b.c": "secretval123"}}), post_mime="application/json",
                   body="<p>secretval123</p>"), 1)
    h, _ = redact_har(har(rec), redact_fields=("b.c",))
    assert "secretval123" not in json.dumps(h)


def test_item14_the_ignore_field_hint_survives_a_shell(tmp_path):
    import shlex
    rec = at(entry("POST", f"{B}/ship", post=J({"shipping.zone": "west"}), post_mime="application/json",
                   rtype="Fetch", body="{}"), 1)
    h, key = redacted(har(get(f"{B}/", 0), rec))
    tape = _write_tape(tmp_path, h, {"tape_id": "t14"}, key=key)
    (tmp_path / "k").write_text(key.hex())
    src = ("import os,json,urllib.request as u;b=os.environ['TRUMANFLOW_BASE_URL'];u.urlopen(b+'/');"
           "u.urlopen(u.Request(b+'/ship',data=json.dumps({'shipping.zone':'east'}).encode(),"
           "headers={'Content-Type':'application/json'}))")
    r = _run(tape, "--fail-on", "values", "--key-file", str(tmp_path / "k"), agent=src)
    hint = next(ln for ln in (r.stdout + r.stderr).splitlines() if "--ignore-field" in ln)
    arg = shlex.split(hint.split("--ignore-field", 1)[1].rstrip(")"))[0]
    r2 = _run(tape, "--fail-on", "values", "--key-file", str(tmp_path / "k"), "--ignore-field", arg, agent=src)
    assert r.returncode == 1 and r2.returncode == 0, r2.stdout + r2.stderr


# ---- item 15: a --strict refusal isn't a query difference ------------------------------------------------------------
def test_item15_a_strict_refusal_is_not_a_query_difference():
    h, key = redacted(har(at(entry("POST", f"{B}/cart?view=full", post=J({"sku": "A"}), post_mime="application/json",
                                   rtype="Fetch", mime="application/json", body="{}"), 1)))
    t = Tape(h, key=key, loose_query=True, strict=True)
    t.match("POST", f"{B}/cart?view=compact", J({"sku": "B"}), "application/json", "Fetch")
    d = diff(t, fail_on=("query",))
    assert t.calls[-1].reason == "values" and d["failed_on"] == [] and not d.get("query_differences")
