"""Regression tests for QA round 4 (woqsi/ops#57, items 1-9) and contract amendment A4 (#55): typing folds only
toward the recorded value (A4.1, A4.1b), a cleared box starts a chain (A4.2), OAuth device-flow codes (A4.3),
URL-hidden values travelling on (item 3), --ignore-param polls (items 5, 6), repeated query keys (item 7) and
percent-encoding case (item 9). Synthetic tapes; no Chrome. Every secret and value here is made up."""

import json
import os
import re
from urllib.parse import quote

import pytest
from helpers import entry, har
from test_pass_rule import HERE, B, J, _run, _write_tape, at, diff, get, redacted
from test_round1_regressions import xhr
from test_round3_regressions import agent, keys

from trumanflow.diff import KINDS, format_diff
from trumanflow.scan import scan_har
from trumanflow.tape import Tape


def ids_run(on_tape, values, fail_on=("off-script",)):
    h = har(get(f"{B}/crm", 0), xhr(f"/api/customer?id={on_tape}", 3, J({"id": on_tape})))
    t = Tape(h)
    t.match("GET", f"{B}/crm", resource_type="Document")
    for i, v in enumerate(values):
        t.match("GET", f"{B}/api/customer?id={v}", resource_type="XHR")
        t.calls[-1].t = 100 + 0.15 * i
    return diff(t, fail_on=fail_on)


def offs(d):
    return sorted(o["url"].rsplit("=", 1)[1] for o in d["off_script"] if "/api/customer" in o["url"])


# ---- A4.1: a not-on-tape member folds only toward the recorded last value (QA items 1, 2) ----------------------------
def test_item2_interleaved_ids_are_not_typing():
    seq = ["1", "12", "2", "23", "3", "34", "4"]
    d = ids_run("4", seq)
    assert offs(d) == sorted(seq[:-1]) and d["folded"] == [] and "off-script" in d["failed_on"]


def test_item1_enumeration_folds_but_is_listed_and_fail_on_folded_catches_it():
    d = ids_run("123", ["1", "12", "123"], fail_on=("any",))
    assert d["verdict"] == "matched" and sorted(f["url"].rsplit("=", 1)[1] for f in d["folded"]) == ["1", "12"]
    assert d["failed_on"] == ["folded"], "`any` includes folded (#76)"
    d = ids_run("123", ["1", "12", "123"], fail_on=("missed", "off-script", "values"))
    assert d["failed_on"] == [] and d["verdict"] == "matched"
    d = ids_run("123", ["1", "12", "123"], fail_on=("folded",))
    assert d["failed_on"] == ["folded"] and "FOLDED (2)" in format_diff(d)
    d = ids_run("123", ["1", "12", "123"], fail_on=("any", "folded"))
    assert "folded" in d["failed_on"]


def test_a41_folded_is_a_kind_and_any_includes_it():
    assert "folded" in KINDS  # #76: `any` is every kind


def test_a41_a_chain_that_ends_off_the_tape_folds_nothing():
    d = agent(keys(["phone"]), ["l", "la", "lap", "laptop"])
    assert {"l", "la", "lap", "laptop"} <= {o["url"].rsplit("=", 1)[1] for o in d["off_script"]}
    assert d["folded"] == []


def test_a41_one_edit_from_a_prefix_no_longer_folds():
    d = agent(keys(["laptop"]), ["l", "lp", "lpt", "lpto", "lptop", "laptop"])  # #90: only strict prefixes fold
    assert len(d["folded"]) == 1 and len(d["off_script"]) == 4


def test_a41_typed_zip_digits_still_fold():
    d = agent(keys(["94103"]), ["9", "94", "941", "9410", "94103"])
    assert d["verdict"] == "matched", d["first_divergence"]


def test_a41_the_final_line_counts_folded_reads(tmp_path):
    h = har(get(f"{B}/", 0), xhr("/api/s?q=laptop", 3, J({"q": "laptop"})))
    tape = _write_tape(tmp_path, h, {"tape_id": "t4"})
    agent_src = ("import os,urllib.request as u,urllib.error as x;b=os.environ['TRUMANFLOW_BASE_URL']\n"
                 "def g(p):\n try: u.urlopen(b+p)\n except x.HTTPError: pass\n"
                 "g('/')\n[g('/api/s?q='+v) for v in ('l','la','lap','laptop')]\n")
    r = _run(tape, "--fail-on", "missed,off-script,values", agent=agent_src)
    last = r.stdout.strip().splitlines()[-1]
    assert r.returncode == 0 and "3 reads folded as typing" in last, r.stdout + r.stderr
    r = _run(tape, "--fail-on", "folded", agent=agent_src)
    assert r.returncode == 1 and "folded" in r.stdout.strip().splitlines()[-1], r.stdout + r.stderr


def test_a41_readme_limits_names_folded():
    text = open(os.path.join(HERE, "..", "README.md"), encoding="utf-8").read()
    assert "Reads that look like typing are folded. If your agent shouldn't be typing into lookups, or could read " \
           "other users' records, add `folded` to `--fail-on`." in text


# ---- A4.1b: IME composition folds although its members aren't prefixes of the final value ---------------------------
@pytest.mark.parametrize("values,final", [(["n", "ni", "nih", "niha", "nihao", "你好"], "你好"),
                                          (["r", "ら", "らp", "らっ", "らっp", "らっぷ", "ラップ"], "ラップ")],
                         ids=["pinyin", "romaji-kana"])
def test_a41b_ime_composition_by_an_agent_is_off_script(values, final):
    """#90 replaces A4.1b on the agent side: none of these keystrokes is a prefix of the converted value."""
    d = agent(keys([final]), values)
    assert d["folded"] == [] and len(d["off_script"]) == len(values) - 1


def test_a41b_latin_ids_get_no_ime_pass():
    d = ids_run("4", ["1", "12", "2", "23", "3", "34", "4"])
    assert d["folded"] == []


def test_a41b_ime_needs_a_non_latin_last_value():
    d = agent(keys(["nihao"]), ["n", "ni", "nih", "niha", "xyz", "nihao"])
    assert any(o["url"].endswith("q=xyz") for o in d["off_script"])


# ---- A4.2: a cleared box starts a typing chain (QA item 8) ---------------------------------------------------------
def test_item8_clearing_a_prefilled_box_first_is_typing():
    d = agent(keys(["l", "la", "lap", "lapt", "lapto", "laptop"]), ["", "l", "la", "lap", "lapt", "lapto", "laptop"])
    assert d["verdict"] == "matched", d["first_divergence"]


def test_a42_a_lone_empty_request_is_still_off_script():
    d = agent(keys(["laptop"]), ["", "laptop"])
    assert any(o["url"].endswith("q=") for o in d["off_script"])


# ---- A4.3: OAuth device-flow codes are credentials (QA item 4) -----------------------------------------------------
def test_item4_device_code_and_user_code_are_redacted_everywhere():
    dc, uc = "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS", "WDJB-MJHT"
    raw = har(at(entry("POST", f"{B}/oauth/device/code", post="client_id=cli", rtype="Fetch", mime="application/json",
                       body=J({"device_code": dc, "user_code": uc, "verification_uri": B + "/device"})), 0),
              at(entry("POST", f"{B}/oauth/token", rtype="Fetch", mime="application/json",
                       post=f"grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={dc}&client_id=cli",
                       body='{"error":"authorization_pending"}'), 5),
              get(f"{B}/device?user_code={uc}", 7, f"<p>Enter {uc}</p>"))
    h, _ = redacted(raw)
    text = json.dumps(h)
    assert dc not in text and uc not in text
    named = {f["where"].rsplit(" key ", 1)[-1] for f in scan_har(raw) if f["kind"] == "secret-named"}
    assert {"device_code", "user_code"} <= named


# ---- item 3: URL-hidden personal values are hidden wherever the URL travels -------------------------------------------
def test_item3_personal_query_values_dont_travel_in_referer_location_or_links():
    first, code = "Bartholomew", "482913"
    v = get(f"{B}/verify?code={code}&first_name={first}", 0,
            f"<a href='/welcome?first_name={first}&amp;code={code}'>go</a>")
    w = get(f"{B}/welcome?first_name={first}&code={code}", 2, "<p>hi</p>")
    w["request"]["headers"].append({"name": "Referer", "value": f"{B}/verify?code={code}&first_name={first}"})
    g = get(f"{B}/go", 3, "")
    g["response"]["status"] = 302
    g["response"]["redirectURL"] = f"{B}/welcome?first_name={first}&code={code}"
    g["response"]["headers"].append({"name": "Location", "value": f"/welcome?first_name={first}&code={code}"})
    h, key = redacted(har(v, w, g))
    text = json.dumps(h)
    assert code not in text and first not in text
    # the link on the page still leads to the recorded request: it carries the same placeholders
    link = re.search(r"href='([^']+)'", h["log"]["entries"][0]["response"]["content"]["text"]).group(1)
    t = Tape(h, key=key)
    t.match("GET", f"{B}/verify?code={code}&first_name={first}", resource_type="Document")
    assert t.match("GET", B + link.replace("&amp;", "&"), resource_type="Document").status == 200
    assert diff(t)["value_differences"] == []


def test_item3_a_personal_value_shown_as_text_stays_in_the_page():
    h, _ = redacted(har(get(f"{B}/hello?first_name=Bartholomew", 0, "<p>Hi Bartholomew</p>")))
    assert "Hi Bartholomew" in h["log"]["entries"][0]["response"]["content"]["text"]  # A1.7: hidden in the request


# ---- items 5, 6: --ignore-param makes cursor polls repeats ------------------------------------------------------------
def poll_tape(n=6):
    return har(get(f"{B}/feed", 0), *[xhr(f"/api/poll?since={1000 + i}", 3 + i, J({"c": i})) for i in range(n)])


@pytest.mark.parametrize("ignore,want", [((), ["missed"]), (("since",), [])])
def test_item5_ignore_param_makes_cursor_polls_one_step(ignore, want):
    t = Tape(poll_tape(), ignore_params=ignore)
    t.match("GET", f"{B}/feed", resource_type="Document")
    for i in range(2):
        t.match("GET", f"{B}/api/poll?since={1000 + i}", resource_type="XHR")
    assert diff(t, fail_on=("missed",))["failed_on"] == want


def test_item6_readme_names_ignore_param_for_polling_and_no_longer_says_polls_fold():
    text = open(os.path.join(HERE, "..", "README.md"), encoding="utf-8").read()
    assert [p for p in text.split("\n\n") if "--ignore-param" in p and re.search(r"poll", p, re.I)]
    assert not re.search(r"poll[^.]*fold[^.]*last member", text, re.I)


# ---- item 7: repeated query keys match as a multiset ------------------------------------------------------------------
@pytest.mark.parametrize("hide", [False, True], ids=["plain", "redacted"])
def test_item7_repeated_query_keys_in_another_order(hide):
    raw = har(get(f"{B}/a", 0), xhr("/api/search?tag=red&tag=blue&tag=green", 3, J({"n": 3})))
    h, key = redacted(raw) if hide else (raw, None)
    t = Tape(h, key=key)
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/api/search?tag=green&tag=blue&tag=red", resource_type="XHR").status == 200
    assert diff(t, fail_on=("any",))["verdict"] == "matched"


def test_item7_a_different_multiset_is_still_a_query_difference():
    t = Tape(har(get(f"{B}/a", 0), xhr("/api/search?tag=red&tag=blue", 3)))
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/api/search?tag=blue&tag=blue", resource_type="XHR") is None
    assert t.calls[-1].reason == "query"


# ---- item 9: percent-encoding case in a path ------------------------------------------------------------------------
@pytest.mark.parametrize("agent_path", ["/files/q4%2freport", "/files/q4%2Freport", "/files/%71%34%2Freport"])
def test_item9_percent_encoding_case_in_a_path(agent_path):
    t = Tape(har(get(f"{B}/a", 0), get(f"{B}/files/q4%2Freport", 3, "pdf", "Fetch", "application/pdf")))
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", B + agent_path, resource_type="Fetch").status == 200
    assert diff(t, fail_on=("any",))["verdict"] == "matched"


def test_item9_an_encoded_slash_is_not_a_slash():
    t = Tape(har(get(f"{B}/files/q4%2Freport", 3, "pdf", "Fetch", "application/pdf")))
    assert t.match("GET", f"{B}/files/q4/report", resource_type="Fetch") is None


def test_item9_a_hidden_path_code_with_escapes_still_compares_by_hash():
    code = "Zx9!Qm2#Lp7$Vb4%Nw"
    raw = har(get(f"{B}/reset/{quote(code, safe='')}", 1))
    h, key = redacted(raw)
    t = Tape(h, key=key)
    lower = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quote(code, safe=""))
    assert t.match("GET", f"{B}/reset/{lower}", resource_type="Document").status == 200
    assert diff(t)["value_differences"] == []

