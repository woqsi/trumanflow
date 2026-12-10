"""QA round 10, Codex leads N5-N14 (woqsi/ops#57; rulings on #55 for N5, N9, N14). No Chrome."""

import copy
import json
import os
import subprocess
import sys

import pytest
from helpers import entry, har
from test_pass_rule import HERE, B, J, at, diff, get
from test_round1_regressions import xhr
from test_round7_regressions import edit, tape_dir

from trumanflow.record import redact_into
from trumanflow.redact import Redactor, redact_har
from trumanflow.scan import scan_har
from trumanflow.tape import Tape, _segment_matches, recorded_body
from trumanflow.values import generated_by_name, repeated_names

UUID_A, UUID_B = "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b", "7c9e1a2b-3d4f-4a5b-8c6d-9e0f1a2b3c4d"


def _no_redact(tmp_path, h, **kw):
    d = tmp_path / "t"
    d.mkdir()
    key = str(tmp_path / "t.key")
    meta = {}
    h = redact_into(copy.deepcopy(h), meta, redact=False, key_file=key, fresh=True, **kw)
    meta.pop("_key_path", None)
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps(meta))
    return str(d), key


def test_n5_generated_values_arent_decided_again_from_unsealed_response_text(tmp_path):
    h = har(get(f"{B}/a", 0, f"<a href='/lookup?item={UUID_A}'>item</a>"), xhr(f"/lookup?item={UUID_A}", 3))
    folder, key = _no_redact(tmp_path, h)

    def wrong():
        t = Tape.load(folder, key_file=key)
        t.match("GET", f"{B}/a", resource_type="Document")
        t.match("GET", f"{B}/lookup?item={UUID_B}", resource_type="XHR")
        return t.seal, diff(t, fail_on=("missed", "off-script", "values"))["failed_on"]
    before = wrong()
    edit(folder, lambda x: x["log"]["entries"][0]["response"]["content"].update(text="<a href='/lookup'>item</a>"))
    assert before[1] and wrong() == before  # the allowlisted edit keeps the seal and changes nothing


def test_n5_a_har_from_elsewhere_is_still_annotated_at_run_time():
    h = har(get(f"{B}/a", 0), xhr("/poll?nonce=k3j4h5g6f7d8s9a0", 3))
    Tape(h, ".")
    assert any("_tfVolatile" in e for e in h["log"]["entries"])


def test_n6_only_the_paths_repeats_are_stored_under_are_read_by_name():
    url = f"{B}/select?ts=1&ts=2&ts%5B9%5D=red"
    assert repeated_names(url) == frozenset({"ts[1]"})
    assert generated_by_name("ts[1]", repeats=repeated_names(url))
    assert not generated_by_name("ts[9]", repeats=repeated_names(url))


def test_n7_no_redact_with_hash_secrets_compares_secrets(tmp_path):
    h = har(get(f"{B}/a", 0), at(entry("POST", f"{B}/demo", post=J({"pin": "1234"}), post_mime="application/json",
                                       rtype="Fetch", body="{}"), 3))
    folder, key = _no_redact(tmp_path, h, hash_secrets=True)
    t = Tape.load(folder, key_file=key)
    assert t.seal == "ok" and t.hash_secrets
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/demo", J({"pin": "4321"}), "application/json", "Fetch")
    assert diff(t, fail_on=("values",))["failed_on"] == ["values"]


@pytest.mark.parametrize("size", [1, 1.0, 7, 7.0])
def test_n8_body_size_is_read_by_value(size):
    e = dict(entry("POST", f"{B}/submit", rtype="Fetch"), _tfFrom="netlog")
    e["request"].pop("postData", None)
    e["request"]["bodySize"] = size
    assert recorded_body(e) is None


def test_n9_the_http_replay_origin_is_the_earliest_document_whatever_the_order():
    a = get("https://a.fixture.invalid/", 0, "<p>A</p>")
    b = get("https://b.fixture.invalid/", 3, "<p>B</p>")
    for order in ([a, b], [b, a]):
        t = Tape(har(*copy.deepcopy(order)), ".")
        assert t.default_origin() == "https://a.fixture.invalid"


@pytest.mark.parametrize("agent,recorded,ok", [
    ("cart;jsessionid=A1b2C3d4", "cart;jsessionid=tfredacted-param-1", True),
    ("cart;jsessionid=", "cart;jsessionid=tfredacted-param-1", False),
    ("basket;jsessionid=A1b2", "cart;jsessionid=tfredacted-param-1", False),
    ("anything", "tfredacted-path-1", True), ("cart", "cart", True), ("cart", "carts", False)])
def test_n10_a_placeholder_inside_a_path_segment_matches_like_a_whole_one(agent, recorded, ok):
    assert _segment_matches(agent, recorded) is ok


def test_n10_the_identical_agent_replays_a_redacted_jsessionid_path():
    h, _ = redact_har(har(get(f"{B}/a", 0), xhr("/cart;jsessionid=A1b2C3d4E5f6G7h8", 3)))
    t = Tape(h, ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/cart;jsessionid=A1b2C3d4E5f6G7h8", resource_type="XHR").status == 200
    assert diff(t, fail_on=("missed", "off-script"))["failed_on"] == []


def test_n11_a_broken_seal_lists_no_array_length_differences(tmp_path):
    h = har(get(f"{B}/a", 0), at(entry("POST", f"{B}/cart", post=J({"items": ["a", "b"]}),
                                       post_mime="application/json", rtype="Fetch", body="{}"), 3))
    folder, key = tape_dir(tmp_path, h)
    edit(folder, lambda x: x["log"]["entries"][0]["request"]["headers"].append({"name": "X-Edited", "value": "1"}))
    t = Tape.load(folder, key_file=key)
    assert t.seal == "broken"
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("POST", f"{B}/cart", J({"items": ["a"]}), "application/json", "Fetch")
    assert not diff(t, fail_on=("none",)).get("value_differences")


def test_n12_a_spaced_password_echoed_with_plus_in_plain_text_is_hidden():
    login = at(entry("POST", f"{B}/login", post="password=blue+sky", rtype="Fetch", body="{}"), 1)
    h, _ = redact_har(har(login, get(f"{B}/next", 2, "status=ok&saved=blue+sky", "Fetch", "text/plain")))
    assert "blue+sky" not in h["log"]["entries"][1]["response"]["content"]["text"]


def test_n13_scan_never_prints_the_value_it_found():
    findings = scan_har(har(get(f"{B}/a", 0), xhr("/api?token=sample-only-7Qx2", 3)))
    assert findings and "sample-only-7Qx2" not in json.dumps(findings)


def test_n14_a_tape_made_with_trumanflow_key_set_checks_out_under_it(tmp_path):
    env_key = "ab" * 32  # made up
    raw = tmp_path / "raw.har"
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-7781"}), post_mime="application/json",
                   rtype="Fetch", body="{}"), 3)
    raw.write_text(json.dumps(har(get(f"{B}/pay", 0), pay)))
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"), TRUMANFLOW_KEY=env_key,
               TRUMANFLOW_KEY_DIR=str(tmp_path / "keys"))
    cp = subprocess.run([sys.executable, "-m", "trumanflow", "redact", str(raw), str(tmp_path / "t")],
                        capture_output=True, text=True, env=env, timeout=60)
    assert cp.returncode == 0 and "TRUMANFLOW_KEY" in cp.stdout
    assert not os.path.exists(tmp_path / "keys")  # no second key written
    os.environ["TRUMANFLOW_KEY"] = env_key
    try:
        assert Tape.load(str(tmp_path / "t")).seal == "ok"
    finally:
        del os.environ["TRUMANFLOW_KEY"]


def test_n14_key_file_still_wins_over_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY", "cd" * 32)
    meta = {}
    redact_into(har(get(f"{B}/a", 0)), meta, redact=True, key_file=str(tmp_path / "k"))
    assert meta["_key_path"] == str(tmp_path / "k") and os.path.exists(tmp_path / "k")


# ---- Fable review of the N4-N14 fixes (dfe3fcd..9b9f937) ---------------------------------------------------------------
def test_f6_1_a_partly_hidden_path_segment_is_listed_as_skipped_not_silently_matched():
    h, _ = redact_har(har(get(f"{B}/a", 0), xhr("/v1/4111111111111111.json", 3)))
    t = Tape(h, ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/v1/5500005555555559.json", resource_type="XHR")
    assert {"field": "path[2]", "reason": "no-hash"} in diff(t, fail_on=("none",))["values_skipped"]


@pytest.mark.parametrize("agent", ["cart;jsessionid=X;admin=1", "cart;jsessionid=a&b=1"])
def test_f6_1_a_hidden_value_cant_take_in_another_parameter(agent):
    assert not _segment_matches(agent, "cart;jsessionid=tfredacted-param-1")


def test_f6_8_an_email_placeholder_in_a_path_matches_the_identical_agent():
    h, _ = redact_har(har(get(f"{B}/a", 0), xhr("/users/alice@corp-mail.io/orders", 3)))
    t = Tape(h, ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/users/alice@corp-mail.io/orders", resource_type="XHR").status == 200


def test_f6_2_scan_locations_hold_no_value_at_all():
    url = "/api?token=sample-only-7Qx2&password=hunter2xyz&email=alice%2Bnews@corp-mail.io"
    jwt_path = "/x/ey" "JhbGciOiJIUzI1NiJ9.ey" "JzdWIiOiIxMjM0In0.sig4/y"
    findings = scan_har(har(get(f"{B}/a", 0), xhr(url, 3), xhr(jwt_path, 4)))
    s = json.dumps(findings, ensure_ascii=False)
    assert findings and not any(v in s for v in ("sample-only", "hunter2", "alice", "ey" "JzdWIi"))
    assert "token=…" in s  # names stay, so a finding can be found


@pytest.mark.parametrize("cmd", ["redact", "key-file-redact"])
def test_f6_3_4_an_invalid_trumanflow_key_is_an_input_error_up_front(tmp_path, cmd):
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(har(get(f"{B}/a", 0))))
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"), TRUMANFLOW_KEY="nothex",
               TRUMANFLOW_KEY_DIR=str(tmp_path / "keys"))
    cp = subprocess.run([sys.executable, "-m", "trumanflow", "redact", str(raw), str(tmp_path / "t")],
                        capture_output=True, text=True, env=env, timeout=60)
    assert cp.returncode == 2 and "TRUMANFLOW_KEY" in cp.stderr and "Traceback" not in cp.stderr
    assert not os.path.exists(tmp_path / "t" / "tape.har")


def test_f6_4_resealing_with_its_own_key_ignores_an_invalid_env_key(tmp_path, monkeypatch):
    """The tape's key at the default path (no --key-file), then an invalid TRUMANFLOW_KEY: resealing uses the tape's own
    key and doesn't crash on the variable."""
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.delenv("TRUMANFLOW_KEY", raising=False)
    first = redact_into(har(get(f"{B}/a", 0), xhr("/s?city=bos", 2), xhr("/s?city=bost", 2.2), xhr("/s?city=boston", 2.4)),
                        {}, redact=True)
    monkeypatch.setenv("TRUMANFLOW_KEY", "nothex")
    m = {}
    again = redact_into(copy.deepcopy(first), m, redact=True)
    assert m["_key_path"].startswith(str(tmp_path / "keys")) and any(e.get("_tfChain") for e in again["log"]["entries"])


def test_f6_5_the_key_hint_doesnt_send_you_to_trumanflow_key_for_an_env_key():
    from trumanflow.cli import _key_hint
    from trumanflow.record import ENV_KEY_NOTE
    assert "trumanflow key" not in _key_hint(ENV_KEY_NOTE, "t") and "TRUMANFLOW_KEY" in _key_hint(ENV_KEY_NOTE, "t")
    assert "trumanflow key t" in _key_hint("/x/k.key", "t")


@pytest.mark.parametrize("text", ["<p>total = a+b+c items</p><script>var s=a+b+c;</script>", '{"formula":"a+b+c"}',
                                  "q=blue+skyline", "darkblue+sky"])
def test_f6_6_the_plus_spelling_is_only_a_whole_form_value(text):
    r = Redactor()
    r.secrets.update({"a b c": "tfredacted-field-1", "blue sky": "tfredacted-field-2"})
    r._compile()
    assert r.scrub(text) == text
    assert r.scrub("x=1&saved=blue+sky") == "x=1&saved=tfredacted-field-2"


def test_f6_9_an_entry_with_no_recorded_time_isnt_the_first_origin():
    timed = get("https://a.fixture.invalid/", 3, "<p>A</p>")
    untimed = get("https://notime.fixture.invalid/x", 0, "<p>N</p>")
    untimed["startedDateTime"] = ""
    assert Tape(har(untimed, timed), ".").default_origin() == "https://a.fixture.invalid"
