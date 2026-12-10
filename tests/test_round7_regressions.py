"""Regression tests for amendment A7 (the tape seal, marks that link past reads the run drops) and QA's interim
round-7 leads (woqsi/ops#57, items 1 and 4-12). Synthetic tapes; no Chrome. Every secret and value here is made up."""

import copy
import json
import os
import time
from decimal import Decimal

import pytest
from helpers import entry, har
from test_pass_rule import B, J, _run, at, diff, get
from test_round1_regressions import xhr
from test_round3_regressions import agent, keys

from trumanflow.cli import safe_start_url, safe_url
from trumanflow.record import redact_into
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import SEAL_NOTE, canonical

TYPED = ["b", "bo", "bos", "bost", "boston"]


def tape_dir(tmp_path, h, name="t", **kw):
    """Redact and seal like `trumanflow redact`, into a tape folder; returns (folder, key file)."""
    d = tmp_path / name
    d.mkdir()
    key_file = str(tmp_path / f"{name}.key")
    meta = {"tape_id": None}
    h = redact_into(copy.deepcopy(h), meta, redact=True, key_file=key_file, **kw)
    meta.pop("_key_path", None)
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps(meta))
    return str(d), key_file


def typed_city(param="city", extra=(), gap=0.2):
    return har(get(f"{B}/a", 0), *[xhr(f"/api/s?{param}={v}", 3 + gap * i) for i, v in enumerate(TYPED)], *extra)


def edit(folder, fn):
    p = os.path.join(folder, "tape.har")
    h = json.load(open(p))
    fn(h)
    json.dump(h, open(p, "w"))


def fill(t, *paths):
    t.match("GET", f"{B}/a", resource_type="Document")
    for p in paths:
        t.match("GET", B + p, resource_type="XHR")
    return t


# ---- A7.1: the tape seal ---------------------------------------------------------------------------------------------
def test_a71_a_redacted_tape_is_sealed_and_checks_out(tmp_path):
    folder, key = tape_dir(tmp_path, typed_city())
    meta = json.load(open(os.path.join(folder, "trumanflow.json")))
    assert meta["seal"]["alg"] == "HMAC-SHA256" and len(meta["seal"]["mac"]) == 64
    t = Tape.load(folder, key_file=key)
    assert t.seal == "ok"
    assert diff(fill(t, "/api/s?city=boston"), fail_on=("missed",))["failed_on"] == []


@pytest.mark.parametrize("change", ["mark", "url", "time", "status", "volatile", "hash"])
def test_a71_an_edit_turns_the_checks_off(tmp_path, change):
    folder, key = tape_dir(tmp_path, typed_city(extra=[at(entry("POST", f"{B}/pay", post=J({"amount": "25.00"}),
                                                                post_mime="application/json", rtype="Fetch",
                                                                body="{}"), 9)]))

    def go(h):
        es = h["log"]["entries"]
        if change == "mark":
            es[2]["_tfChain"]["links"][0][1]["city"] = "c"
        elif change == "url":
            es[0]["request"]["url"] += "?x=1"
        elif change == "time":
            es[3]["startedDateTime"] = "2026-12-01T10:00:30.000Z"
        elif change == "status":
            es[3]["response"]["status"] = 0
        elif change == "volatile":
            es[-1]["_tfVolatile"] = {"body": ["amount"]}
        else:
            es[-1]["_tfValues"]["body"]["amount"] = "0" * 16
    edit(folder, go)
    t = Tape.load(folder, key_file=key)
    assert t.seal == "broken" and t.values_checked() == {"false": "seal: " + SEAL_NOTE}
    assert not any("_tfChain" in e or "_tfValues" in e or "_tfVolatile" in e for e in t.entries)
    d = diff(fill(t, "/api/s?city=boston"), fail_on=("missed",))
    assert d["folded"] == [] and "missed" in d["failed_on"]  # nothing folds: every keystroke is required


def test_a71_the_cli_warns_and_values_any_strict_exit_2(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/", 0), xhr("/api/s?q=laptop", 3)))
    edit(folder, lambda h: h["log"]["entries"][1].update(startedDateTime="2026-12-01T10:00:09.000Z"))
    src = "import os,urllib.request as u;u.urlopen(os.environ['TRUMANFLOW_BASE_URL']+'/')"
    r = _run(folder, "--key-file", key, agent=src)
    assert r.returncode == 0 and SEAL_NOTE in r.stderr
    assert "tape changed since it was sealed" in r.stdout.strip().splitlines()[-1]
    for flags in (("--fail-on", "values"), ("--fail-on", "any"), ("--strict",)):
        r = _run(folder, "--key-file", key, *flags, agent=src)
        assert r.returncode == 2 and SEAL_NOTE in r.stderr and "Traceback" not in r.stderr, flags


def test_a71_without_the_key_the_seal_is_not_checked(tmp_path):
    folder, _ = tape_dir(tmp_path, har(get(f"{B}/", 0)))
    r = _run(folder, agent="import os,urllib.request as u;u.urlopen(os.environ['TRUMANFLOW_BASE_URL']+'/')",
             env={"TRUMANFLOW_KEY_DIR": str(tmp_path / "nokeys")})
    assert r.returncode == 0 and "tape seal not checked (no key)" in r.stderr


def test_a71_a_wrong_key_is_a_broken_seal(tmp_path):
    folder, _ = tape_dir(tmp_path, typed_city())
    other = tmp_path / "other.key"
    other.write_text("ab" * 32)
    assert Tape.load(folder, key_file=str(other)).seal == "broken"


def test_a71_redact_reseals_keeping_good_marks_and_dropping_untrusted_ones(tmp_path):
    folder, key = tape_dir(tmp_path, typed_city())
    h = json.load(open(os.path.join(folder, "tape.har")))
    # untouched, with the key: marks and hashes kept, sealed again
    meta = {}
    again = redact_into(copy.deepcopy(h), meta, redact=True, key_file=key)
    assert [e.get("_tfChain") for e in again["log"]["entries"]] == [e.get("_tfChain") for e in h["log"]["entries"]]
    assert any(e.get("_tfValues") for e in again["log"]["entries"]) and meta["seal"]
    # edited: the marks can't be trusted or worked out again, so they're dropped, and the new seal covers that
    h["log"]["entries"][0]["startedDateTime"] = "2026-12-01T09:00:00.000Z"
    meta = {}
    fixed = redact_into(copy.deepcopy(h), meta, redact=True, key_file=key)
    assert not any("_tfChain" in e or "_tfValues" in e for e in fixed["log"]["entries"]) and meta["seal"]


def test_a71_a_sidecar_that_isnt_an_object_is_an_input_error(tmp_path):
    folder, key = tape_dir(tmp_path, har(get(f"{B}/", 0)))
    for junk in ([], None, "x"):
        json.dump(junk, open(os.path.join(folder, "trumanflow.json"), "w"))
        with pytest.raises(ValueError, match="isn't a JSON object"):
            Tape.load(folder, key_file=key)


# ---- A7.2: marks link past reads the run drops -----------------------------------------------------------------------
@pytest.mark.parametrize("param", ["q", "city"])
def test_a72_a_background_poll_between_keystrokes(tmp_path, param):
    es = [get(f"{B}/a", 0)] + [xhr(f"/api/s?{param}={v}", 3 + 0.2 * i) for i, v in enumerate(TYPED[:2])] + \
        [xhr("/api/s?trending=1", 3.3)] + [xhr(f"/api/s?{param}={v}", 3.4 + 0.2 * i) for i, v in enumerate(TYPED[2:])]
    folder, key = tape_dir(tmp_path, har(*es))
    t = fill(Tape.load(folder, key_file=key, background="trending"), f"/api/s?{param}=boston")
    assert diff(t, fail_on=("missed",))["failed_on"] == []


@pytest.mark.parametrize("param", ["q", "city"])
def test_a72_an_aborted_keystroke(tmp_path, param):
    es = [get(f"{B}/a", 0)] + [xhr(f"/api/s?{param}={v}", 3 + 0.2 * i) for i, v in enumerate(TYPED)]
    es[3]["response"]["status"] = 0
    folder, key = tape_dir(tmp_path, har(*es))
    t = fill(Tape.load(folder, key_file=key), f"/api/s?{param}=boston")
    assert diff(t, fail_on=("missed",))["failed_on"] == []


# ---- item 1: a path segment hidden as a known secret is compared -----------------------------------------------------
@pytest.mark.parametrize("agent_seg,diffs", [("my_secret_tok_99Zq", False), ("attacker_wrong_tok_77", True),
                                             ("tfredacted-param-999", True)])
def test_item1_a_path_segment_hidden_as_a_known_secret_is_compared(tmp_path, agent_seg, diffs):
    tok = "my_secret_tok_99Zq"
    h = har(get(f"{B}/a", 0), xhr(f"/login?token={tok}", 3), xhr(f"/users/{tok}/profile", 6))
    folder, key = tape_dir(tmp_path, h)
    t = Tape.load(folder, key_file=key)
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/login?token={tok}", resource_type="XHR")
    t.match("GET", f"{B}/users/{agent_seg}/profile", resource_type="XHR")
    assert ("values" in diff(t, fail_on=("values",))["failed_on"]) is diffs


# ---- items 4-6: branches and scripts ---------------------------------------------------------------------------------
def test_item4_branches_before_an_ime_step_still_count():
    d = agent(keys(["你好"]), ["nihao", "nihao1", "nihao", "nihao2", "nihao", "nihao3", "nihao", "你好"])
    assert len({f["url"].rsplit("=", 1)[1] for f in d["folded"]} & {"nihao1", "nihao2", "nihao3"}) <= 1


def test_item5_a_blocked_chain_does_not_block_a_clean_one_later():
    t = Tape(har(get(f"{B}/a", 0), xhr("/api/s?q=4", 3), xhr("/api/s?q=boston", 9)))
    t.match("GET", f"{B}/a", resource_type="Document")
    now = 100.0
    for v in ["4", "41", "4", "42", "4", None, *TYPED]:
        if v is None:
            now += 2.5
            continue
        t.match("GET", f"{B}/api/s?q={v}", resource_type="XHR")
        t.calls[-1].t = now
        now += 0.15
    offs = {o["url"].rsplit("=", 1)[1] for o in diff(t)["off_script"]}
    assert not offs & set(TYPED[:-1])


@pytest.mark.parametrize("values,folds", [(["t", "te", "tes", "tesu", "tesut", "tesuto", "ﾃｽﾄ"], False),
                                          (["さ", "さと", "さとう", "さとうk", "すずき"], False),
                                          (["김", "김k", "박"], False),
                                          (["n", "に", "にh", "にほ", "にほn", "にほん", "にほんg", "日本語"], False)])
def test_item6_scripts_around_a_trailing_latin_letter(values, folds):
    d = agent(keys([values[-1]]), values)
    assert (d["verdict"] == "matched") is folds, d["first_divergence"]


# ---- item 7: exact boundaries and HTML entities ----------------------------------------------------------------------
def test_item7_a_longer_value_and_page_text_stay():
    body = "<h1>Results for Ann</h1><a href='/report?q=Annual'>r</a><a href='/team?name=Annabel'>t</a>"
    h, _ = redact_har(har(get(f"{B}/search?name=Ann", 0, body)))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert "name=Annabel" in text and "q=Annual" in text and "Results for Ann" in text


@pytest.mark.parametrize("link", ["/search?name=O&#x27;Neil", "/search?name=O&#39;Neil", "/search?name=O&apos;Neil",
                                  "/search?name=O&#x27;Neil&amp;page=2"])
def test_item7_a_hidden_value_in_an_html_entity_link(link):
    h, _ = redact_har(har(get(f"{B}/search?name=O%27Neil", 0, f'<a href="{link}">x</a>')))
    text = h["log"]["entries"][0]["response"]["content"]["text"]
    assert "Neil" not in text and ("page=2" in text) == ("page=2" in link)


# ---- item 8: secrets inside printed URLs -----------------------------------------------------------------------------
def test_item8_printed_and_reported_urls_hide_secrets_in_query_values():
    tok = "rst916a8764edfd37af81875644936a"
    assert tok not in safe_start_url(f"{B}/?next=/reset/{tok}") and tok not in safe_url(f"{B}/?next=/reset/{tok}")
    from urllib.parse import quote
    u = f"{B}/graphql?variables=" + quote(json.dumps({"password": "hunter2Zx9Lm", "first": 10}))
    assert "hunter2Zx9Lm" not in safe_url(u)


# ---- item 9: numeric credentials in a request and its echo -----------------------------------------------------------
@pytest.mark.parametrize("num", ["12345.00", "4.72913e5"])
def test_item9_a_numeric_credential_and_its_echo_share_a_placeholder(num):
    e = at(entry("POST", f"{B}/otp", post='{"otp":' + num + '}', post_mime="application/json",
                 body=f"<p>code {num} sent</p>"), 1)
    h, _ = redact_har(har(e))
    req = json.loads(h["log"]["entries"][0]["request"]["postData"]["text"])["otp"]
    page = h["log"]["entries"][0]["response"]["content"]["text"]
    assert num not in json.dumps(h) and page == f"<p>code {req} sent</p>"


# ---- item 10: bracketed dotted names on the command line -------------------------------------------------------------
@pytest.mark.parametrize("name", ["[shipping.zone]", '["shipping.zone"]'])
def test_item10_keep_field_names_a_literal_dotted_key(name):
    e = at(entry("POST", f"{B}/save", post=J({"shipping.zone": "west_zone_kept"}), post_mime="application/json",
                 body="<p>ok</p>"), 1)
    h, _ = redact_har(har(e), keep_fields=(name,))
    assert "west_zone_kept" in json.dumps(h)


@pytest.mark.parametrize("name", ["[a.b]", '["a.b"]', "a.b"])
def test_item10_redact_field_names_a_literal_dotted_key(name):
    e = at(entry("POST", f"{B}/save", post=J({"outer": {"a.b": "mysecret123Zq"}}), post_mime="application/json",
                 body="<p>mysecret123Zq</p>"), 1)
    h, _ = redact_har(har(e), redact_fields=(name,))
    assert "mysecret123Zq" not in json.dumps(h)


# ---- item 11: number bombs -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("bomb", ["1e999999999", "-1e-999999999", "9" * 5000 + ".5"])
def test_item11_any_exponent_compares_fast(bomb):
    t0 = time.time()
    c = canonical(Decimal(bomb))
    assert time.time() - t0 < 1 and len(c) < 6000
    assert canonical(Decimal("1e999999999")) == canonical(Decimal("10e999999998")) != canonical(Decimal("1e999999998"))


def test_item11_a_recorded_bomb_redacts_and_the_agent_gets_an_answer():
    e = at(entry("POST", f"{B}/pay", post='{"amount":1e999999999}', post_mime="application/json", rtype="Fetch",
                 body='{"max":1e999999999}', mime="application/json"), 1)
    h, _ = redact_har(har(e))
    t = Tape(h)
    assert t.match("POST", f"{B}/pay", '{"amount":-1e-999999999}', "application/json", "Fetch") is not None


# ---- item 12: deep bodies --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("depth", [1200, 5000])
def test_item12_deeply_nested_bodies_redact(depth):
    body = "[" * depth + "]" * depth
    e = at(entry("POST", f"{B}/deep", post=body, post_mime="application/json", rtype="Fetch", body=body,
                 mime="application/json"), 1)
    h, _ = redact_har(har(e))
    from trumanflow.scan import scan_har
    scan_har(h)
    assert h["log"]["entries"][0]["request"]["postData"]["text"] == body


# ---- A7.3: the seal covers what decides a step or a match ----------------------------------------------------------------
def transfer(tmp_path):
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-7781", "amount": "25.00"}),
                   post_mime="application/json", rtype="Fetch", body="{}"), 3)
    img = at(entry(url=f"{B}/img/logo.png", body="", mime="image/png", rtype="Image"), 1)
    return tape_dir(tmp_path, har(get(f"{B}/pay", 0), img, pay))


@pytest.mark.parametrize("change", ["ping", "status-0", "netlog", "background", "purpose", "body", "rtype", "index"])
def test_a73_fields_that_decide_a_step_are_sealed(tmp_path, change):
    folder, key = transfer(tmp_path)

    def go(h):
        e = h["log"]["entries"][2]
        if change == "ping":
            e["_resourceType"] = "Ping"
        elif change == "status-0":
            e["response"]["status"] = 0
        elif change == "netlog":
            e["_tfFrom"] = "netlog"
        elif change == "background":
            e["_tfBackground"] = True
        elif change == "purpose":
            e["request"]["headers"].append({"name": "Sec-Purpose", "value": "prefetch"})
        elif change == "body":
            e["request"]["postData"]["text"] = e["request"]["postData"]["text"].replace("tfredacted", "x")
        elif change == "rtype":
            e["_resourceType"] = "Image"
        else:
            e["_index"] = 7
    edit(folder, go)
    assert Tape.load(folder, key_file=key).seal == "broken"


@pytest.mark.parametrize("change", ["response-text", "trim-the-image", "reverse-order"])
def test_a73_edits_that_relax_nothing_keep_the_seal(tmp_path, change):
    folder, key = transfer(tmp_path)

    def go(h):
        es = h["log"]["entries"]
        if change == "response-text":
            es[0]["response"]["content"]["text"] = "<p>Pay a friend</p>"
        elif change == "trim-the-image":
            h["log"]["entries"] = [e for e in es if "/img/" not in e["request"]["url"]]
        else:
            es.reverse()
    edit(folder, go)
    assert Tape.load(folder, key_file=key).seal == "ok"


def test_a73_an_added_entry_breaks_the_seal(tmp_path):
    folder, key = transfer(tmp_path)
    edit(folder, lambda h: h["log"]["entries"].append(dict(get(f"{B}/api/admin", 5, "{}", "Image", "image/png"),
                                                          _index=9)))
    assert Tape.load(folder, key_file=key).seal == "broken"


@pytest.mark.parametrize("damage", ["alg", "mac", "removed", "entries", "tape-id"])
def test_a73_the_sidecars_seal_is_the_one_that_counts(tmp_path, damage):
    folder, key = transfer(tmp_path)
    p = os.path.join(folder, "trumanflow.json")
    side = json.load(open(p))
    if damage == "alg":
        side["seal"]["alg"] = "HMAC-SHA1"
    elif damage == "mac":
        m = side["seal"]["mac"]
        side["seal"]["mac"] = ("1" if m[0] == "0" else "0") + m[1:]  # always a change (it was a no-op 1 time in 16)
    elif damage == "removed":
        side.pop("seal")
    elif damage == "entries":
        side["seal"]["entries"] = side["seal"]["entries"][1:]
    else:
        side["tape_id"] = "someone-else"
    json.dump(side, open(p, "w"))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_a73_a_sidecar_copied_from_another_tape_under_one_key(tmp_path):
    a, key = tape_dir(tmp_path, typed_city(), name="a")
    b_raw = har(get(f"{B}/a", 0), *[xhr(f"/api/s?city={c}", 3 + 0.8 * i) for i, c in enumerate(["rome", "oslo", "lima"])])
    d = tmp_path / "b"
    d.mkdir()
    meta = {"tape_id": None}
    hb = redact_into(copy.deepcopy(b_raw), meta, redact=True, key_file=key)
    (d / "tape.har").write_text(json.dumps(hb))
    (d / "trumanflow.json").write_text(open(os.path.join(a, "trumanflow.json")).read())
    assert Tape.load(str(d), key_file=key).seal == "broken"
