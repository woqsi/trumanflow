"""QA round 11 (woqsi/ops#57) on 568a4c2: four round-10 classes closed whole (every entry path, every key source,
every output channel), and the other misses. No Chrome."""

import copy
import json
import os
import re
import subprocess
import sys

import pytest
from helpers import entry, har
from test_pass_rule import HERE, B, J, at, diff, get
from test_round1_regressions import xhr

from trumanflow.record import redact_into
from trumanflow.redact import redact_har
from trumanflow.scan import format_findings, scan_har
from trumanflow.tape import Tape, sidecar_for
from trumanflow.values import generated_by_name, key_candidates, query_values, repeated_names

K_OTHER, K_ENV = "6b" * 32, "7c" * 32  # made up


def _cli(*args, env=None, home=None):
    e = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    e.pop("TRUMANFLOW_KEY", None)
    e.update(env or {})
    return subprocess.run([sys.executable, "-m", "trumanflow", *args], capture_output=True, text=True, env=e, timeout=60)


def _transfer(tmp_path, keys):
    raw = tmp_path / "raw.har"
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-7781", "name": "Jane Quux"}),
                   post_mime="application/json", rtype="Fetch", body="{}"), 3)
    raw.write_text(json.dumps(har(get(f"{B}/pay", 0), pay)))
    return raw


def _strip(folder):
    p = os.path.join(folder, "tape.har")

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not (isinstance(k, str) and k.startswith(("_tf", "_trumanflow")))}
        return [strip(v) for v in o] if isinstance(o, list) else o
    h = json.loads(re.sub(r"tfredacted-[a-z]+-\d+", "x", json.dumps(strip(json.load(open(p))))))
    json.dump(h, open(p, "w"))


# ---- N1 class: every entry path finds the tape's sidecar and key -----------------------------------------------------
def test_n1_a_bare_tape_har_and_its_folder_load_the_same(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.delenv("TRUMANFLOW_KEY", raising=False)
    raw = _transfer(tmp_path, None)
    assert _cli("redact", str(raw), str(tmp_path / "t"), env={"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}).returncode == 0
    folder = str(tmp_path / "t")
    assert Tape.load(folder).seal == Tape.load(os.path.join(folder, "tape.har")).seal == "ok"
    _strip(folder)
    assert Tape.load(folder).seal == Tape.load(os.path.join(folder, "tape.har")).seal == "broken"


def test_n1_every_command_finds_the_sidecar_beside_a_bare_tape_har(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    assert _cli("redact", str(_transfer(tmp_path, None)), str(tmp_path / "t"), env=keys).returncode == 0
    bare = str(tmp_path / "t" / "tape.har")
    assert sidecar_for(bare) == sidecar_for(str(tmp_path / "t"))
    k = _cli("key", bare, env=keys)
    assert k.returncode == 0 and re.fullmatch(r"[0-9a-f]{64}", k.stdout.strip())
    assert _cli("scan", bare, env=keys).returncode == 0


# ---- N14 class: every key source; the seal says which key is the tape's ---------------------------------------------
def test_n14_run_finds_the_tapes_key_among_all_the_users_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.delenv("TRUMANFLOW_KEY", raising=False)
    folder = str(tmp_path / "t")
    os.makedirs(folder)
    meta = {}
    h = redact_into(har(get(f"{B}/a", 0)), meta, redact=True)
    meta.pop("_key_path")
    json.dump(h, open(os.path.join(folder, "tape.har"), "w"))
    json.dump(meta, open(os.path.join(folder, "trumanflow.json"), "w"))
    wrong = tmp_path / "wrong.key"
    wrong.write_text(K_OTHER)
    monkeypatch.setenv("TRUMANFLOW_KEY", K_ENV)  # another tape's key in the environment
    assert Tape.load(folder).seal == "ok"  # the default-path key verifies
    assert Tape.load(folder, key_file=str(wrong)).seal == "ok"  # a wrong --key-file doesn't hide the right key
    monkeypatch.setenv("TRUMANFLOW_KEY", "not-a-key")
    assert Tape.load(folder).seal == "ok"  # a bad variable doesn't hide it either


def test_n14_reseal_under_the_variable_keeps_the_tapes_key_and_its_hashes(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    assert _cli("redact", str(_transfer(tmp_path, None)), str(tmp_path / "t0"), env=keys).returncode == 0
    cp = _cli("redact", str(tmp_path / "t0" / "tape.har"), str(tmp_path / "t1"), env={**keys, "TRUMANFLOW_KEY": K_ENV})
    assert cp.returncode == 0
    h0 = json.load(open(tmp_path / "t0" / "tape.har"))
    h1 = json.load(open(tmp_path / "t1" / "tape.har"))
    assert [e.get("_tfValues") for e in h0["log"]["entries"]] == [e.get("_tfValues") for e in h1["log"]["entries"]]
    os.environ["TRUMANFLOW_KEY"], os.environ["TRUMANFLOW_KEY_DIR"] = K_ENV, keys["TRUMANFLOW_KEY_DIR"]
    try:
        assert Tape.load(str(tmp_path / "t1")).seal == "ok"
    finally:
        del os.environ["TRUMANFLOW_KEY"], os.environ["TRUMANFLOW_KEY_DIR"]


def test_n14_a_fresh_redact_under_the_variable_seals_with_it_and_a_bad_one_doesnt_block_key_file(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    raw = _transfer(tmp_path, None)
    assert _cli("redact", str(raw), str(tmp_path / "a"), env={**keys, "TRUMANFLOW_KEY": K_ENV}).returncode == 0
    assert not os.path.exists(tmp_path / "keys")
    cp = _cli("redact", str(raw), str(tmp_path / "b"), "--key-file", str(tmp_path / "b.key"),
              env={**keys, "TRUMANFLOW_KEY": "not-a-key"})
    assert cp.returncode == 0 and os.path.exists(tmp_path / "b.key")
    bad = _cli("redact", str(raw), str(tmp_path / "c"), env={**keys, "TRUMANFLOW_KEY": "not-a-key"})
    assert bad.returncode == 2 and "TRUMANFLOW_KEY" in bad.stderr


def test_n14_key_candidates_order_and_dedupe(tmp_path, monkeypatch):
    kf = tmp_path / "k"
    kf.write_text(K_ENV)
    monkeypatch.setenv("TRUMANFLOW_KEY", K_ENV)
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    cands, _ = key_candidates("tid", str(kf))
    assert [w for _, w in cands] == [str(kf)]  # the same key from two sources is tried once


# ---- N6 class: a repeat's path and a literal key are never the same path ---------------------------------------------
@pytest.mark.parametrize("url,literal", [
    ("/s?ts=1&ts=2&ts%5B1%5D=red", '["ts[1]"]'), ("/s?ts%5B1%5D=red", "ts[1]"),
    ("/s?ts=1&ts=2&ts=3&ts%5B2%5D=red", '["ts[2]"]'), ("/s?time%5B0%5D=9&time%5B1%5D=17", "time[1]"),
    ("/s?=x&=y&%5B1%5D=z", '["[1]"]'), ("/s?ts=1&ts=2&ts%5B1%5D=A&%5B%22ts%5B1%5D%22%5D=B", '["[\\"ts[1]\\"]"]')])
def test_n6_a_literal_key_never_shares_a_repeats_path(url, literal):
    """Encoded only when it would collide: a PHP-style `time[1]` with no `time` repeated keeps its plain path."""
    q = query_values(B + url)
    assert literal in q and not generated_by_name(literal, repeats=repeated_names(B + url))
    assert len(q) == len(url.split("?", 1)[1].split("&"))  # no parameter lost


def test_n6_the_literal_ts1_is_compared_beside_repeats():
    t = Tape(har(get(f"{B}/a", 0), xhr("/select?ts=1&ts=2&ts%5B1%5D=red", 3)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/select?ts=5&ts=6&ts%5B1%5D=blue", resource_type="XHR")
    assert diff(t, fail_on=("off-script",))["failed_on"] == ["off-script"]


# ---- N13 class: no output channel of scan holds a value --------------------------------------------------------------
SECRET = "QwErTyUiOpAsDfGhJkLzXc"


@pytest.mark.parametrize("make", [
    lambda: xhr(f"/reset/{SECRET}?token=abc123def456ghi789", 3),
    lambda: xhr(f"/reset/{SECRET.lower()}xyzabc", 3),
    lambda: dict(xhr("/api#token=" + SECRET, 3)),
    lambda: dict(entry("GET", f"wss://bob:{SECRET}@chat.example.test/ws?token={SECRET}", rtype="WebSocket", body=""),
                 _webSocketMessages=[{"type": "receive", "time": 0, "opcode": 1, "data": "mail alice@corp-mail.io"}],
                 startedDateTime="2026-12-01T10:00:03.000Z"),
])
def test_n13_no_scan_output_holds_the_value(make):
    findings = scan_har(har(get(f"{B}/a", 0), make()))
    for out in (json.dumps(findings, ensure_ascii=False), format_findings(findings)):
        assert SECRET not in out and SECRET.lower() not in out


# ---- the others -----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("uri", ["data:text/csv;charset=utf-8,name%2Cemail%0AJane%2Cjane.doe%40acme-corp.io",
                                 'data:application/json,{"email":"jane.doe@acme-corp.io"}'])
def test_export_links_are_redacted_like_text(uri):
    h, _ = redact_har(har(get(f"{B}/a", 0, f"<a download href='{uri}'>Export</a>")))
    assert "jane.doe" not in json.dumps(h)


@pytest.mark.parametrize("svg", ["<img src=\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'>"
                                 "<path d='M 4111 1111 1111 1111'/></svg>\">",
                                 'url("data:image/svg+xml,%3Cpath d=%22M250%20250%200%200%200%20135-220%20216%22/%3E")'])
def test_inline_images_keep_their_numbers(svg):
    h, _ = redact_har(har(get(f"{B}/a", 0, svg)))
    assert h["log"]["entries"][0]["response"]["content"]["text"] == svg


def test_a_shape_escaped_twice_in_a_body_over_1_mb():
    ak = "Zk9/QmV4aW5nL3Rlc3Qva2V5LzEyMzQ1Njc4OTA="
    inner = json.dumps({"conn": "AccountName=demo;AccountKey=" + ak}).replace("/", "\\/")
    body = json.dumps({"pad": "x" * 1_100_000, "payload": inner}).replace("/", "\\/")
    h, _ = redact_har(har(get(f"{B}/cfg", 0, body, "Fetch", "application/json")))
    assert "QmV4aW5nL3Rlc3Qva2V5" not in json.dumps(h)


def test_an_email_in_a_write_path_is_compared(tmp_path):
    key = str(tmp_path / "k")
    h = redact_into(har(get(f"{B}/admin", 0), at(entry("POST", f"{B}/api/users/jane.doe@acme-corp.io/delete",
                                                       post="{}", post_mime="application/json", rtype="Fetch"), 3)),
                    {}, redact=True, key_file=key)
    t = Tape(h, ".", key=bytes.fromhex(open(key).read().strip()))
    t.match("GET", f"{B}/admin", resource_type="Document")
    t.match("POST", f"{B}/api/users/mallory@evil-corp.io/delete", "{}", "application/json", "Fetch")
    assert "values" in diff(t, fail_on=("values",))["failed_on"]


def test_resealing_keeps_a_generated_mark_on_a_hidden_value(tmp_path):
    key = str(tmp_path / "k")
    u = "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b"
    first = redact_into(har(get(f"{B}/a", 0), xhr(f"/cb?x={u}&ts=1", 3)), {}, redact=True, key_file=key,
                        redact_fields=("x",))
    vol = first["log"]["entries"][1].get("_tfVolatile")
    assert vol and "x" in vol.get("query", [])
    again = redact_into(copy.deepcopy(first), {}, redact=True, key_file=key, redact_fields=("x",))
    assert "x" in (again["log"]["entries"][1].get("_tfVolatile") or {}).get("query", [])


# ---- Fable review of 568a4c2..9deafe0: the classes, closed further ---------------------------------------------------
def test_c1_a_symlink_to_tape_har_finds_the_tapes_sidecar(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    assert _cli("redact", str(_transfer(tmp_path, None)), str(tmp_path / "t"), env=keys).returncode == 0
    link = tmp_path / "link.har"
    link.symlink_to(tmp_path / "t" / "tape.har")
    assert sidecar_for(str(link)) == str((tmp_path / "t" / "trumanflow.json").resolve())
    assert _cli("key", str(link), env=keys).returncode == 0


def test_c1_redact_reads_the_tapes_sidecar_from_a_folder_or_its_tape_har(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    raw = _transfer(tmp_path, None)
    h = json.load(open(raw))
    d = tmp_path / "src"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps({"start_url": f"{B}/pay", "keep_fields": ["to"]}))
    for i, src in enumerate((str(d), str(d / "tape.har"))):
        cp = _cli("redact", src, str(tmp_path / f"o{i}"), env=keys)
        assert cp.returncode == 0
        meta = json.load(open(tmp_path / f"o{i}" / "trumanflow.json"))
        # the start URL stays with the tape; field rules aren't taken from an unsealed sidecar, and redact says so
        assert meta["start_url"] == f"{B}/pay" and meta["keep_fields"] == []
        assert "--keep-field to" in cp.stdout


@pytest.mark.parametrize("cmd", ["check", "scan", "key"])
def test_c1_a_sidecar_that_isnt_an_object_is_an_input_error(tmp_path, cmd):
    d = tmp_path / "t"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(har(get(f"{B}/a", 0))))
    (d / "trumanflow.json").write_text("[1]")
    cp = _cli(cmd, str(d))
    assert cp.returncode == 2 and "Traceback" not in cp.stderr


def test_c2_resealing_keeps_hashes_of_hidden_values_beside_clear_ones(tmp_path):
    key = str(tmp_path / "k")
    h = har(get(f"{B}/a", 0), at(entry("POST", f"{B}/api/t", post=J({"amount": 50, "name": "Jane Quux"}),
                                       post_mime="application/json", rtype="Fetch", body="{}"), 2))
    first = redact_into(h, {}, redact=True, key_file=key)
    again = redact_into(copy.deepcopy(first), {}, redact=True, key_file=key)
    assert first["log"]["entries"][1]["_tfValues"] == again["log"]["entries"][1]["_tfValues"]
    assert "name" in again["log"]["entries"][1]["_tfValues"]["body"]


def test_c2_a_malformed_variable_that_is_the_only_key_is_an_input_error(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY", "not-a-key")
    with pytest.raises(ValueError, match="TRUMANFLOW_KEY"):
        key_candidates("tid-with-no-key", None)
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    os.makedirs(tmp_path / "keys")
    (tmp_path / "keys" / "tid.key").write_text("ab" * 32)
    assert [w for _, w in key_candidates("tid", None)[0]] == [str(tmp_path / "keys" / "tid.key")]


def test_c2_key_prints_only_a_key_that_verifies_the_seal(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    assert _cli("redact", str(_transfer(tmp_path, None)), str(tmp_path / "t"), env=keys).returncode == 0
    other = tmp_path / "other.key"
    other.write_text(K_OTHER)
    cp = _cli("key", str(tmp_path / "t"), "--key-file", str(other), env=keys)
    assert cp.returncode == 2 and "doesn't verify" in cp.stderr


def test_c2_an_existing_key_file_is_used_not_overwritten(tmp_path):
    kf = tmp_path / "mine.key"
    kf.write_text(K_OTHER)
    raw = _transfer(tmp_path, None)
    assert _cli("redact", str(raw), str(tmp_path / "t"), "--key-file", str(kf)).returncode == 0
    assert kf.read_text().strip() == K_OTHER
    assert Tape.load(str(tmp_path / "t"), key_file=str(kf)).seal == "ok"


def test_c2_a_malformed_key_file_is_named(tmp_path):
    kf = tmp_path / "bad.key"
    kf.write_text("nope")
    with pytest.raises(ValueError, match="bad.key"):
        key_candidates("tid", str(kf))


@pytest.mark.parametrize("url,ignore,ignored_path", [("/s?tag=a&tag=b", "tag", "tag[1]"),
                                                     ("/s?items%5B0%5D=a", "items[0]", "items[0]")])
def test_c3_ignore_param_covers_repeats_and_literal_keys(url, ignore, ignored_path):
    from trumanflow.values import ignored
    assert ignored(ignored_path, {ignore}, repeated_names(B + url))


def test_c3_a_literal_graphql_dotted_key_doesnt_replace_the_variable():
    q = query_values(B + "/g?variables=%7B%22id%22%3A%225%22%7D&variables.id=999")
    assert q["variables.id"] == "5" and q['["variables.id"]'] == "999"


def test_c3_a_repeated_literal_bracket_key_stays_a_multiset():
    t = Tape(har(get(f"{B}/a", 0), xhr("/s?id%5B0%5D=a&id%5B0%5D=b", 3)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/s?id%5B0%5D=b&id%5B0%5D=a", resource_type="XHR").status == 200


@pytest.mark.parametrize("page,secret", [
    ('{"users":{"jane.doe@acme.io":{"api_key":"Zx9Yw8Vu7Ts6Rq5PzK"}}}', "jane.doe"),
    ('{"sessions":{"Qx7Vw9Zp2Lm4Rt8K":{"password":"Hunter2abcXyz9"}}}', "Qx7Vw9Zp2Lm4Rt8K")])
def test_c4_a_key_name_that_is_a_value_isnt_printed(page, secret):
    findings = scan_har(har(get(f"{B}/a", 0, page, "Fetch", "application/json")))
    assert findings and secret not in json.dumps(findings) and secret not in format_findings(findings)


@pytest.mark.parametrize("url,secret", [("/login/abcde?password=abcde", "abcde"),
                                        ("/users/jane.doe/edit?token=Qx7Vw9Zp2Lm4Rt8K", "jane.doe")])
def test_c4_short_and_dotted_path_values_arent_printed(url, secret):
    findings = scan_har(har(get(f"{B}/a", 0), xhr(url, 3)))
    assert findings and secret not in format_findings(findings)


def test_c4_completeness_urls_are_redacted_in_the_sidecar(tmp_path):
    meta = {"completeness": {"netlog_only_unexplained": [{"method": "GET",
                                                          "url": f"{B}/reset/Qx7Vw9Zp2Lm4Rt8KzY?token=Zp2Lm4Rt8KQx7Vw9"}]}}
    login = at(entry("POST", f"{B}/login", post="token=Zp2Lm4Rt8KQx7Vw9", rtype="Document", body="ok"), 1)
    redact_into(har(login), meta, redact=True, key_file=str(tmp_path / "k"))
    assert "Zp2Lm4Rt8KQx7Vw9" not in json.dumps(meta["completeness"])


def test_d1_an_unclosed_quote_before_data_image_isnt_an_asset():
    page = '{"msg":"prefix \'data:image/png is refused","card":"4111 1111 1111 1111","phone":"+1 415 555 0134"}'
    h, _ = redact_har(har(get(f"{B}/a", 0, page, "Fetch", "application/json")))
    t = h["log"]["entries"][0]["response"]["content"]["text"]
    assert "4111 1111" not in t and "555 0134" not in t


@pytest.mark.parametrize("path", ["/u/Hunter2abcXyz9.json", "/u/Hunter2abcXyz9/x"])
def test_d2_a_credential_in_a_path_is_hashed_whole_or_part_alike(tmp_path, path):
    """One rule for path values, the QA r7 item 1 ruling: a path segment holding a value is compared by keyed hash,
    whether the value is all of the segment or part of it (the open question is on woqsi/ops#56)."""
    h = redact_into(har(at(entry("POST", f"{B}/login", post="password=Hunter2abcXyz9", rtype="Document", body="ok"), 1),
                        get(f"{B}{path}", 2)), {}, redact=True, key_file=str(tmp_path / "k"))
    assert (h["log"]["entries"][1].get("_tfValues") or {}).get("path")


# ---- second Fable re-check (9deafe0..21d8872) -------------------------------------------------------------------------
def test_r2_1a_a_tape_folder_whose_tape_har_is_a_link_is_one_tape(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    assert _cli("redact", str(_transfer(tmp_path, None)), str(tmp_path / "t"), env=keys).returncode == 0
    elsewhere = tmp_path / "store"
    elsewhere.mkdir()
    (tmp_path / "t" / "tape.har").rename(elsewhere / "x.har")
    (tmp_path / "t" / "tape.har").symlink_to(elsewhere / "x.har")
    assert sidecar_for(str(tmp_path / "t" / "tape.har")) == str(tmp_path / "t" / "trumanflow.json")
    assert _cli("key", str(tmp_path / "t" / "tape.har"), env=keys).returncode == 0


@pytest.mark.parametrize("side", ['{"keep_fields":5}', '{"keep_fields":"to"}', '{"start_url":5}', '{"tape_id":7}'])
@pytest.mark.parametrize("cmd", ["scan", "redact", "check"])
def test_r2_1b_a_sidecar_field_of_the_wrong_type_is_an_input_error(tmp_path, side, cmd):
    d = tmp_path / "t"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(har(get(f"{B}/a", 0))))
    (d / "trumanflow.json").write_text(side)
    args = [cmd, str(d)] + ([str(tmp_path / "out")] if cmd == "redact" else [])
    cp = _cli(*args)
    assert cp.returncode == 2 and "Traceback" not in cp.stderr and "internal error" not in cp.stderr


def test_r2_1c_redact_takes_no_field_rules_from_an_unsealed_sidecar(tmp_path):
    raw = tmp_path / "x.har"
    login = at(entry("POST", f"{B}/login", post="password=Hunter2abcXyz9", rtype="Document", body="ok"), 1)
    raw.write_text(json.dumps(har(login)))
    (tmp_path / "trumanflow.json").write_text(json.dumps({"keep_fields": ["password"], "hash_secrets": True}))
    cp = _cli("redact", str(raw), str(tmp_path / "out"), env={"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")})
    assert cp.returncode == 0 and "Hunter2abcXyz9" not in (tmp_path / "out" / "tape.har").read_text()
    assert "--keep-field password" in cp.stdout
    assert json.load(open(tmp_path / "out" / "trumanflow.json"))["hash_secrets"] is False


def test_r2_1d_a_reseal_keeps_the_sealed_hash_secrets_setting(tmp_path):
    key = str(tmp_path / "k")
    h = har(at(entry("POST", f"{B}/login", post=J({"password": "Hunter2abcXyz9"}), post_mime="application/json",
                     rtype="Fetch", body="{}"), 1))
    first = redact_into(h, {}, redact=True, key_file=key, hash_secrets=True)
    m = {}
    redact_into(copy.deepcopy(first), m, redact=True, key_file=key, hash_secrets=None)
    assert m["hash_secrets"] is True
    m2 = {}
    redact_into(copy.deepcopy(first), m2, redact=True, key_file=str(tmp_path / "other.key"), hash_secrets=None)
    assert m2["hash_secrets"] is False  # no verified seal: not carried


def test_r2_2a_record_checks_an_existing_key_file_before_starting(tmp_path):
    bad = tmp_path / "bad.key"
    bad.write_text("nope")
    cp = _cli("record", "--headless", "--key-file", str(bad), "--dir", str(tmp_path / "tapes"), "x",
              env={"TRUMANFLOW_CHROME": "/nonexistent"})
    assert cp.returncode == 2 and "bad.key" in cp.stderr and not os.path.exists(tmp_path / "tapes")


def test_r2_2b_the_broken_seal_message_names_the_wrong_key_case(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    assert _cli("redact", str(_transfer(tmp_path, None)), str(tmp_path / "t"), env=keys).returncode == 0
    script = tmp_path / "a.py"
    script.write_text("pass")
    cp = _cli("run", str(tmp_path / "t"), "--mode", "http", "--origin", B, "--fail-on", "missed", "--quiet", "--",
              sys.executable, str(script), env={"TRUMANFLOW_KEY_DIR": str(tmp_path / "none"), "TRUMANFLOW_KEY": K_OTHER})
    assert cp.returncode == 2 and "none of the keys you hold" in cp.stderr


def test_r2_2c_a_malformed_default_key_doesnt_hide_a_good_variable(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    os.makedirs(tmp_path / "keys")
    (tmp_path / "keys" / "tid.key").write_text("garbage")
    monkeypatch.setenv("TRUMANFLOW_KEY", K_ENV)
    assert [w for _, w in key_candidates("tid", None)[0]] == ["TRUMANFLOW_KEY"]


def test_r2_2d_a_tape_id_cant_leave_the_key_folder():
    from trumanflow.values import default_key_path
    with pytest.raises(ValueError):
        default_key_path("../../x")


@pytest.mark.parametrize("rec,agent", [("/s?tag=a&tag=b", "/s?tag=a&tag%5B1%5D=b"),
                                       ("/s?tag=a&tag%5B1%5D=b", "/s?tag=a&tag=b"),
                                       ("/s?ts=1&ts=2", "/s?ts=1&ts%5B1%5D=77"),
                                       ("/g?variables.id=5", "/g?variables=%7B%22id%22%3A%225%22%7D")])
def test_r2_3ab_a_repeat_and_a_literal_key_differ_between_two_urls(rec, agent):
    t = Tape(har(get(f"{B}/a", 0), xhr(rec, 3)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", B + agent, resource_type="XHR")
    assert diff(t, fail_on=("off-script",))["failed_on"] == ["off-script"]


def test_r2_3a_a_form_body_repeat_and_a_literal_key_differ():
    rec = at(entry("POST", f"{B}/f", post="tag=a&tag=b", post_mime="application/x-www-form-urlencoded",
                   rtype="Fetch", body="{}"), 3)
    t = Tape(har(get(f"{B}/a", 0), rec), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/f", "tag=a&tag%5B1%5D=b", "application/x-www-form-urlencoded", "Fetch")
    assert diff(t, fail_on=("values", "fields", "off-script"))["failed_on"]


def test_r2_3c_a_repeated_literal_that_collides_is_still_a_multiset():
    t = Tape(har(get(f"{B}/a", 0), xhr("/s?a=1&a=2&a%5B1%5D=x&a%5B1%5D=y", 3)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/s?a=1&a=2&a%5B1%5D=y&a%5B1%5D=x", resource_type="XHR").status == 200
    assert diff(t, fail_on=("off-script",))["failed_on"] == []


def test_r2_3d_ignore_field_covers_a_repeated_form_field():
    rec = at(entry("POST", f"{B}/f", post="tag=a&tag=b", post_mime="application/x-www-form-urlencoded",
                   rtype="Fetch", body="{}"), 3)
    t = Tape(har(get(f"{B}/a", 0), rec), ".", ignore_fields=("tag",))
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/f", "tag=x&tag=y", "application/x-www-form-urlencoded", "Fetch")
    assert diff(t, fail_on=("values",))["failed_on"] == []


@pytest.mark.parametrize("page,secret", [
    ('{"https://x.test/reset/Qx7Vw9Zp2Lm4Rt8Kab":{"password":"Hunter2abcXyz9"}}', "Qx7Vw9Zp2Lm4Rt8Kab"),
    ('{"Jane Quux":{"api_key":"Zx9Yw8Vu7Ts6Rq5PzK"}}', "Quux"),
    ('{"jane.doe":{"api_key":"Zx9Yw8Vu7Ts6Rq5PzK"}}', "jane.doe"),
    ('{"QwErTyUiOpAsDfG":{"password":"Hunter2abcXyz9"}}', "QwErTyUiOpAsDfG"),
    ('{"jane\uff20acme.io":{"api_key":"Zx9Yw8Vu7Ts6Rq5PzK"}}', "jane")])
def test_r2_4ab_no_name_that_is_a_value_is_printed(page, secret):
    findings = scan_har(har(get(f"{B}/a", 0, page, "Fetch", "application/json")))
    out = json.dumps(findings, ensure_ascii=False) + format_findings(findings)
    assert findings and secret not in out


@pytest.mark.parametrize("url", ["/login/%61bcde?password=abcde", "/login/abcdex/abcde_y?password=abcde"])
def test_r2_4c_a_value_encoded_or_inside_a_word_isnt_printed(url):
    out = format_findings(scan_har(har(get(f"{B}/a", 0), xhr(url, 3))))
    assert "bcde" not in out


def test_r2_4d_ordinary_long_names_stay_readable():
    from trumanflow.scan import _plain_name
    assert all(_plain_name(n) for n in ("X-Amz-Security-Token", "billing_address_line1", "oauth2_token", "password2"))
    assert not any(_plain_name(n) for n in ("QwErTyUiOpAsDfGhJkLz", "Zp2Lm4Rt8KQx7Vw9", "jane.doe"))


def test_r2_4e_report_urls_not_on_the_tape_are_redacted(tmp_path):
    meta = {"completeness": {"netlog_only_unexplained": [{
        "method": "GET", "url": f"{B}/api?token=Zp2Lm4Rt8KQx7Vw9&password=hunter2xyz",
        "initiator": f"{B}/reset/Qx7Vw9Zp2Lm4Rt8KzY#access_token=Ab12Cd34Ef56Gh78Ij"}]}}
    redact_into(har(get(f"{B}/a", 0)), meta, redact=True, key_file=str(tmp_path / "k"))
    s = json.dumps(meta["completeness"])
    assert not any(x in s for x in ("Zp2Lm4", "hunter2", "Qx7Vw9", "Ab12Cd"))


@pytest.mark.parametrize("text,gone", [
    ('{"a":"\'data:image/png","card":"4111 1111 1111 1111","b":"it\'s"}', "4111 1111"),
    ("prose 'data:image/png is refused, call +1 415 555 0134, it's fine", "555 0134"),
    ('\\"data:image/png is refused card 4111 1111 1111 1111\\"', "4111 1111")])
def test_r2_data_only_a_real_inline_asset_is_skipped(text, gone):
    h, _ = redact_har(har(get(f"{B}/a", 0, text)))
    assert gone not in h["log"]["entries"][0]["response"]["content"]["text"]
