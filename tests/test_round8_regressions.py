"""Regression tests for QA round 8 (woqsi/ops#57: T1-T3, N1-N12) and amendment A7.4 (#55): a broken seal turns off
everything the tape asserts, a trumanflow-redacted tape without a seal is broken, and numeric echoes. Chrome only for
N5."""

import copy
import json
import os

import pytest
from helpers import entry, har
from test_pass_rule import HERE, B, J, at, diff, get
from test_replay_hardening import needs_chrome
from test_round1_regressions import xhr
from test_round7_regressions import edit, tape_dir

from trumanflow.cli import safe_url
from trumanflow.har import check_har
from trumanflow.record import redact_into
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import SEALED_FIELDS


def transfer(tmp_path, name="t"):
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-7781", "amount": "25.00"}),
                   post_mime="application/json", rtype="Fetch", body="{}"), 3)
    return tape_dir(tmp_path, har(get(f"{B}/pay", 0), pay), name=name)


# ---- N1 / A7.4b: stripping the metadata doesn't skip the seal --------------------------------------------------------
def test_n1_a_redacted_tape_stripped_of_its_seal_is_broken(tmp_path):
    folder, key = transfer(tmp_path)

    def strip(h):
        for k in ("_tfSeal", "_tfTapeId", "_trumanflowRedacted", "_tfHashSecrets"):
            h["log"].pop(k, None)
        for e in h["log"]["entries"]:
            for f in SEALED_FIELDS:
                e.pop(f, None)
        h["log"]["entries"][1]["_resourceType"] = "Ping"
    edit(folder, strip)
    side = os.path.join(folder, "trumanflow.json")
    meta = json.load(open(side))
    meta.pop("seal")
    json.dump(meta, open(side, "w"))
    assert Tape.load(folder, key_file=key).seal == "broken"  # its placeholders still show it was redacted


def test_n1_a_plain_har_with_no_trumanflow_trace_is_unsealed_not_broken(tmp_path):
    d = tmp_path / "plain"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(har(get(f"{B}/", 0))))
    assert Tape.load(str(d)).seal == "none"


# ---- A7.4a: a broken seal compares no tape value ---------------------------------------------------------------------
def test_a74a_a_broken_seal_lists_no_value_differences(tmp_path):
    folder, key = transfer(tmp_path)
    edit(folder, lambda h: h["log"]["entries"][0].update(time=999))
    t = Tape.load(folder, key_file=key)
    t.match("GET", f"{B}/pay", resource_type="Document")
    t.match("POST", f"{B}/api/transfer", J({"to": "acct-0000", "amount": "99999.00"}), "application/json", "Fetch")
    d = diff(t, fail_on=("values",))
    assert d["value_differences"] == [] and {"seal"} == {s["reason"] for s in d["values_skipped"]}
    assert t.values_checked()["false"].startswith("seal")


def test_a74a_built_in_name_rules_still_apply(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), xhr("/poll?ts=111", 3)))
    edit(folder, lambda h: h["log"]["entries"][0].update(time=999))
    t = Tape.load(folder, key_file=key)
    assert t.seal == "broken" and t.match("GET", f"{B}/poll?ts=999", resource_type="XHR") is not None


# ---- N2: duplicate _index values -------------------------------------------------------------------------------------
def test_n2_duplicate_entry_ids_are_refused():
    h = har(get(f"{B}/a", 0), get(f"{B}/b", 1))
    h["log"]["entries"][1]["_index"] = 0
    with pytest.raises(ValueError, match="share _index 0"):
        check_har(h)
    h["log"]["entries"][1]["_index"] = "1"
    with pytest.raises(ValueError, match="_index"):
        check_har(h)


# ---- N3: escaped secret shapes in report URLs ------------------------------------------------------------------------
@pytest.mark.parametrize("value", ["ghp%5F" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
                                   "sk%5Flive%5F" + "4eC39HqLyjWDarjtT1zdp7dc"])
def test_n3_an_escaped_secret_shape_in_an_agent_url_is_masked(value):
    out = safe_url(f"{B}/api/x?note={value}")
    assert "a1B2c3D4" not in out and "4eC39HqL" not in out and "tfredacted" in out


# ---- N4: re-redaction keeps a path segment's hash --------------------------------------------------------------------
def test_n4_re_redacting_keeps_a_path_segments_hash(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/verify/246810", 0)))
    h = json.load(open(os.path.join(folder, "tape.har")))
    first = h["log"]["entries"][0]["_tfValues"]["path"]
    meta = {}
    again = redact_into(copy.deepcopy(h), meta, redact=True, key_file=key)
    assert again["log"]["entries"][0]["_tfValues"]["path"] == first
    t = Tape(again, key=bytes.fromhex(open(key).read().strip()), strict=True)
    assert t.match("GET", f"{B}/verify/246810", resource_type="Document") is not None


# ---- N5: a Chrome that dies while the agent waits --------------------------------------------------------------------
CRASH_AND_WAIT = """
import asyncio, json, os, time, urllib.request
import websockets
async def main():
    port = os.environ["TRUMANFLOW_CDP_PORT"]
    ws = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version"))["webSocketDebuggerUrl"]
    async with websockets.connect(ws) as c:
        await c.send(json.dumps({"id": 1, "method": "Browser.crash"}))
        try:
            await asyncio.wait_for(c.recv(), 3)
        except Exception:
            pass
asyncio.run(main())
time.sleep(60)
"""


@needs_chrome
def test_n5_run_stops_a_waiting_agent_when_the_replay_chrome_dies(tmp_path):
    import subprocess
    import sys
    import time
    agent = tmp_path / "agent.py"
    agent.write_text(CRASH_AND_WAIT)
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    t0 = time.time()
    r = subprocess.run([sys.executable, "-m", "trumanflow", "run", os.path.join(HERE, "..", "examples", "quotes-toscrape",
                        "tape"), "--mode", "browser", "--quiet", "--", sys.executable, str(agent)],
                       capture_output=True, text=True, timeout=120, env=env)
    assert time.time() - t0 < 25 and r.returncode == 3 and "died while the agent was running" in r.stderr, \
        r.stdout[-400:] + r.stderr[-400:]


# ---- N6: a numeric OTP in GraphQL variables --------------------------------------------------------------------------
@pytest.mark.parametrize("num", ["472913", "4.72913e5"])
def test_n6_a_numeric_otp_in_graphql_variables(num):
    from urllib.parse import parse_qsl, quote, urlsplit
    url = f"{B}/graphql?variables=" + quote('{"otp":' + num + '}')
    h, _ = redact_har(har(get(url, 0)))
    out = h["log"]["entries"][0]["request"]["url"]
    v = dict(parse_qsl(urlsplit(out).query))["variables"]
    assert num not in out and "472913" not in out and json.loads(v)["otp"].startswith("tfredacted")


# ---- N7: answers follow recorded time --------------------------------------------------------------------------------
def test_n7_repeats_are_answered_in_recorded_time_order():
    h = har(get(f"{B}/a", 0), xhr("/poll", 3, '{"n":1}'), xhr("/poll", 6, '{"n":2}'))
    es = h["log"]["entries"]
    es[1], es[2] = es[2], es[1]
    t = Tape(h)
    assert [t.match("GET", f"{B}/poll", resource_type="XHR").body for _ in range(2)] == [b'{"n":1}', b'{"n":2}']


# ---- N8: a bare tape.har finds its default key -----------------------------------------------------------------------
def test_n8_a_bare_tape_har_finds_its_default_key(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    raw = har(get(f"{B}/pay", 0))
    meta = {}
    h = redact_into(raw, meta, redact=True)
    p = tmp_path / "tape.har"
    p.write_text(json.dumps(h))
    t = Tape.load(str(p))
    assert t.key is not None and t.seal == "ok"


# ---- N9: more apostrophe spellings -----------------------------------------------------------------------------------
@pytest.mark.parametrize("form", ["O&#X27;Neil", "O&#0039;Neil", "O&amp;#39;Neil", "O\\u0027Neil", "O\\x27Neil"])
def test_n9_more_ways_to_write_an_apostrophe(form):
    page = '<script>var u = "/search?name=' + form + '";</script><a href="/search?name=O%27Neil\\u0026p=2">n</a>'
    h, _ = redact_har(har(get(f"{B}/search?name=O%27Neil", 0, page)))
    assert "Neil" not in h["log"]["entries"][0]["response"]["content"]["text"]


# ---- N10 / A7.4c: numeric echoes in another format -------------------------------------------------------------------
@pytest.mark.parametrize("sent,echo", [("472913.0", "472913"), ("4.72913E5", "472913"), ("0.472913e6", "472913"),
                                       ("472913", "472913.0"), ("472913", "4.72913e5")])
def test_n10_an_otp_echoed_in_another_number_format(sent, echo):
    e = at(entry("POST", f"{B}/otp", post='{"otp":' + sent + '}', post_mime="application/json",
                 body=f"<p>code {echo} sent</p>"), 1)
    h, _ = redact_har(har(e))
    assert f"code {echo} sent" not in h["log"]["entries"][0]["response"]["content"]["text"]


def test_n10_short_numbers_and_prices_stay():
    e = at(entry("POST", f"{B}/otp", post='{"otp":472913}', post_mime="application/json",
                 body="<p>Total 47.29, 3 items, order 4729</p>"), 1)
    h, _ = redact_har(har(e))
    assert h["log"]["entries"][0]["response"]["content"]["text"] == "<p>Total 47.29, 3 items, order 4729</p>"


# ---- N11: --keep-field targets exactly -------------------------------------------------------------------------------
@pytest.mark.parametrize("name,kept,hidden", [("[a.b]", "literalVal2Zq", "nestedVal1Zq"),
                                              ('["a.b"]', "literalVal2Zq", "nestedVal1Zq"),
                                              ("a.b", "nestedVal1Zq", "literalVal2Zq")])
def test_n11_keep_field_targets_the_literal_key_or_the_nested_path(name, kept, hidden):
    body = json.dumps({"a": {"b": "nestedVal1Zq"}, "a.b": "literalVal2Zq"})
    e = at(entry("POST", f"{B}/save", post=body, post_mime="application/json", rtype="Fetch", body="{}"), 1)
    h, _ = redact_har(har(e), keep_fields=(name,))
    text = json.dumps(h)
    assert kept in text and hidden not in text


# ---- N12: malformed sidecar fields and seals -------------------------------------------------------------------------
@pytest.mark.parametrize("meta", [{"tape_id": 5}, {"hash_secrets": "no"}, {"start_url": 42}, {"seal": "x"}])
def test_n12_a_sidecar_field_of_the_wrong_type_is_an_input_error(tmp_path, meta):
    folder, key = transfer(tmp_path)
    side = os.path.join(folder, "trumanflow.json")
    m = json.load(open(side))
    m.update(meta)
    json.dump(m, open(side, "w"))
    with pytest.raises(ValueError, match="wrong type"):
        Tape.load(folder, key_file=key)


def test_n12_a_non_ascii_seal_mac_is_a_broken_seal(tmp_path):
    folder, key = transfer(tmp_path)
    side = os.path.join(folder, "trumanflow.json")
    m = json.load(open(side))
    m["seal"]["mac"] = "é"
    json.dump(m, open(side, "w"))
    assert Tape.load(folder, key_file=key).seal == "broken"


# ---- T1-T3 -----------------------------------------------------------------------------------------------------------
def test_t1_a_latin_letter_after_hangul_is_not_composable_input():
    t = Tape(har(get(f"{B}/a", 0), *[xhr(f"/search?q={v}", 3 + 0.3 * i) for i, v in enumerate(["김", "김a", "北京"])]))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/search?q=北京", resource_type="XHR")
    assert len(diff(t, fail_on=("missed",))["missed"]) == 2


def test_t2_another_parameter_changing_ends_the_prefix_run():
    t = Tape(har(get(f"{B}/a", 0), xhr("/search?q=cat&lang=en", 3), xhr("/search?q=cat&lang=fr", 6)))
    t.match("GET", f"{B}/a", resource_type="Document")
    for i, (q, lang) in enumerate([("c", "en"), ("ca", "en"), ("cat", "en"), ("cat", "fr")]):
        t.match("GET", f"{B}/search?q={q}&lang={lang}", resource_type="XHR")
        t.calls[-1].t = 100 + 0.1 * i
    d = diff(t, fail_on=("off-script",))
    assert d["failed_on"] == [] and [f["url"].split("q=")[1].split("&")[0] for f in d["folded"]] == ["c", "ca"]


def test_t3_a_generated_parameter_doesnt_reorder_repeats(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/a", 0), xhr("/poll?ts=a", 3, '{"n":1}'),
                                         xhr("/poll?ts=ab", 3.5, '{"n":2}')))
    t = Tape.load(folder, key_file=key)
    assert [t.match("GET", f"{B}/poll?ts=q{i}", resource_type="XHR").body for i in (1, 2)] == [b'{"n":1}', b'{"n":2}']



# ---- Codex 11 and 15 (QA r8 addendum) ---------------------------------------------------------------------
def test_codex11_a_reset_url_nested_in_the_start_url_is_redacted_in_the_sidecar(tmp_path):
    from urllib.parse import quote
    tok = "rst916a8764edfd37af81875644936a"
    start = f"{B}/login?next=" + quote(f"/reset/{tok}", safe="")
    meta = {"start_url": start}
    h = redact_into(har(get(f"{B}/login", 0)), meta, redact=True, key_file=str(tmp_path / "k"))
    assert tok not in json.dumps(meta) and tok not in json.dumps(h)


@pytest.mark.parametrize("code,want", [(0, "warning"), (-5, "error")])
def test_codex15_a_clean_close_leaves_a_pending_answer_as_a_warning(monkeypatch, code, want):
    import asyncio

    from test_round5_regressions import Proc, Replay

    import trumanflow.cli as cli
    monkeypatch.setattr(cli.chrome, "is_up", lambda port: False)
    r = Replay(True)
    r.errors.append({"error": "GET: could not replay the recorded response (Session with given id not found.)",
                     "severity": "error"})
    asyncio.run(cli._check_browser_alive(0, Proc([code]), None, r))
    assert r.errors[0]["severity"] == want


# ---- QA r9 interim: entities without `;`, and the grouped-number limit in the README ----------------------------------
@pytest.mark.parametrize("form", ["O&#39Neil", "O&#x27Neil", "O&aposNeil"])
def test_r9_an_entity_without_its_semicolon_still_hides_the_value(form):
    h, _ = redact_har(har(get(f"{B}/search?name=O%27Neil", 0, f'<a href="/search?name={form}">x</a>')))
    assert "Neil" not in h["log"]["entries"][0]["response"]["content"]["text"]


def test_a74c_the_readme_names_the_thousands_grouped_echo_limit():
    text = open(os.path.join(HERE, "..", "README.md"), encoding="utf-8").read()
    assert "472,913" in text and "thousands separators" in text


# ---- Grok lead, 9 Dec: a stripped tape that keeps _tfFrom / _tfBackground ----------------------------------------------
@pytest.mark.parametrize("field,value", [("_tfFrom", "netlog"), ("_tfBackground", True)])
@pytest.mark.parametrize("hidden", [True, False], ids=["with-a-placeholder", "no-placeholder"])
def test_grok_a_stripped_tape_keeping_a_step_classification_field_needs_its_seal(tmp_path, field, value, hidden):
    body = J({"note": "rent"}) if hidden else J({"qty": 1})
    pay = at(entry("POST", f"{B}/api/transfer", post=body, post_mime="application/json", rtype="Fetch", body="{}"), 3)
    folder, key = tape_dir(tmp_path, har(get(f"{B}/pay", 0), pay))

    def strip(h):
        for k in [k for k in h["log"] if k.startswith(("_tf", "_trumanflow"))]:
            h["log"].pop(k)
        for e in h["log"]["entries"]:
            for k in [k for k in e if k.startswith("_tf")]:
                e.pop(k)
        h["log"]["entries"][1][field] = value
    edit(folder, strip)
    side = os.path.join(folder, "trumanflow.json")
    meta = json.load(open(side))
    meta.pop("seal")
    json.dump(meta, open(side, "w"))
    t = Tape.load(folder, key_file=key)
    t.match("GET", f"{B}/pay", resource_type="Document")
    assert t.seal == "broken" and diff(t, fail_on=("missed",))["failed_on"] == ["missed"]


# ---- QA round 9, Grok leads G1, G4, G6 (woqsi/ops#57) -----------------------------------------------------------------
def test_g1_latin_letters_after_hangul_are_not_ime_input():
    from trumanflow.diff import _convert_step, _ime_step
    assert not _ime_step("김a", "김치") and not _convert_step("김a", "김치")
    assert _ime_step("김ㅊ", "김치")  # Hangul key by key still composes
    assert _ime_step("とうきょうt", "とうきょうと") and _convert_step("東京t", "東京と")  # romaji after kana or Han


def test_g1_the_recorded_side_doesnt_make_reads_optional_for_kim_a_kimchi():
    from urllib.parse import quote
    vals = ["김", "김a", "김치"]
    t = Tape(har(get(f"{B}/a", 0), *[xhr("/search?q=" + quote(v), 3 + 0.3 * i) for i, v in enumerate(vals)]), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/search?q=" + quote("김치"), resource_type="XHR")
    assert diff(t, fail_on=("missed",))["failed_on"] == ["missed"]


def test_g4_a_repeated_cache_buster_is_generated_every_time():
    from trumanflow.values import generated_by_name
    reps = frozenset({"ts[1]", "_[2]", "q[1]"})  # the exact paths repeats are stored under (N6)
    assert generated_by_name("ts[1]", repeats=reps) and generated_by_name("_[2]", repeats=reps)
    assert not generated_by_name("q[1]", repeats=reps) and not generated_by_name("ts[9]", repeats=reps)
    assert not generated_by_name("ts[1]", kind="body", repeats=reps)  # a body field named ts is data (A1.2)
    # a literal bracketed name that doesn't repeat (a PHP-style array) keeps its own name (Fable diff review)
    assert not any(generated_by_name(p) for p in ("t[1]", "ts[0]", "time[1]", "rand[3]"))
    t = Tape(har(get(f"{B}/a", 0), xhr("/poll?ts=1&ts=2", 3), xhr("/poll?ts=3&ts=4", 6)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    for _ in range(2):
        t.match("GET", f"{B}/poll?ts=9&ts=8", resource_type="XHR")
    assert diff(t, fail_on=("missed", "off-script"))["failed_on"] == []


@pytest.mark.parametrize("nested", ["reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0",
                                    "%252Freset%252F9f8e7d6c5b4a39281706f5e4d3c2b1a0",
                                    "%25252Freset%25252F9f8e7d6c5b4a39281706f5e4d3c2b1a0"])
def test_g6_a_nested_start_url_relative_or_encoded_again_is_masked(nested, tmp_path):
    from trumanflow.cli import safe_start_url
    u = f"{B}/login?next={nested}"
    assert "9f8e7d6c5b4a" not in safe_url(u) and "9f8e7d6c5b4a" not in safe_start_url(u)
    meta = {"start_url": u}
    redact_into(har(get(f"{B}/a", 0)), meta, redact=True, key_file=str(tmp_path / "k"))
    assert "9f8e7d6c5b4a" not in meta["start_url"]
