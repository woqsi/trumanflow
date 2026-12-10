"""QA round 13 (woqsi/ops#57) on c69cac7: the Antigravity leads, closed as classes. No Chrome."""

import json
import os
import subprocess
import sys

import pytest
from helpers import entry, har
from test_pass_rule import HERE, B, J, at, diff, get
from test_round1_regressions import xhr

from trumanflow.diff import step_key
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import base_name, generated_by_name, secret_field


def _cli(*args, env=None):
    e = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    e.pop("TRUMANFLOW_KEY", None)
    e.update(env or {})
    return subprocess.run([sys.executable, "-m", "trumanflow", *args], capture_output=True, text=True, env=e, timeout=60)


def _write(path, h):
    path.write_text(json.dumps(h))
    return path


# ---- r13_50: a hidden value nothing can compare is never a silent pass ------------------------------------------------
def test_a_path_value_without_its_hash_means_values_arent_checked(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    raw = _write(tmp_path / "raw.har", har(get(f"{B}/admin", 0), at(entry(
        "POST", f"{B}/api/users/jane.doe@acme-corp.io/delete", post="{}", post_mime="application/json",
        rtype="Fetch", body="{}"), 2)))
    assert _cli("redact", str(raw), str(tmp_path / "t1"), "--key-file", str(tmp_path / "k1"), env=keys).returncode == 0
    cp = _cli("redact", str(tmp_path / "t1" / "tape.har"), str(tmp_path / "t2"), "--key-file", str(tmp_path / "k2"),
              env=keys)
    assert cp.returncode == 0 and "dropped" in cp.stdout  # redact says the marks went
    t = Tape.load(str(tmp_path / "t2"), key_file=str(tmp_path / "k2"))
    assert t.unhashed_values() >= 1 and t.values_checked() is not True


# ---- r13_51: `key` on a tape.har copied away from its folder ------------------------------------------------------------
def test_key_on_a_copied_away_tape_har_prints_the_same_key(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    raw = _write(tmp_path / "raw.har", har(get(f"{B}/a", 0)))
    assert _cli("redact", str(raw), str(tmp_path / "t"), env=keys).returncode == 0
    (tmp_path / "away").mkdir()
    (tmp_path / "away" / "tape.har").write_text((tmp_path / "t" / "tape.har").read_text())
    a, b = _cli("key", str(tmp_path / "t"), env=keys), _cli("key", str(tmp_path / "away" / "tape.har"), env=keys)
    assert a.returncode == b.returncode == 0 and a.stdout == b.stdout
    plain = _write(tmp_path / "plain.har", har(get(f"{B}/a", 0)))
    c = _cli("key", str(plain), env=keys)
    assert c.returncode == 2 and "Traceback" not in c.stderr


# ---- r13_52: an empty GraphQL value (or any empty container) in a step key ----------------------------------------------
@pytest.mark.parametrize("q", ["variables=%7B%7D", "variables=%7B%22filters%22%3A%5B%5D%7D",
                               "variables=%7B%7D&extensions=%7B%7D", "variables=%7B%22a%22%3A%7B%7D%7D"])
def test_an_empty_graphql_value_is_a_hashable_step(q):
    e = xhr(f"/graphql?operationName=Me&{q}", 3)
    hash(step_key(e))
    t = Tape(har(get(f"{B}/a", 0), e), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/graphql?operationName=Me&{q}", resource_type="XHR")
    assert diff(t, fail_on=("missed", "off-script", "values"))["failed_on"] == []


# ---- r13_53: an array-indexed credential name is the credential ---------------------------------------------------------
@pytest.mark.parametrize("path", ["password[]", "password[0]", "password[0][1]", "user[password]", "creds.password[2]"])
def test_an_indexed_credential_name_reads_as_the_credential(path):
    assert base_name(path) in ("password",) and secret_field(path)


@pytest.mark.parametrize("q", ["password%5B%5D=Hunter2abcXyz9", "password%5B0%5D=Hunter2abcXyz9",
                               "pin%5B%5D=48291375&x=1", "user%5Bpassword%5D=Hunter2abcXyz9"])
def test_an_indexed_credential_in_a_query_is_hidden(q):
    h, _ = redact_har(har(get(f"{B}/a", 0), xhr(f"/q?{q}", 2)))
    assert "Hunter2abcXyz9" not in json.dumps(h) and "48291375" not in json.dumps(h)


def test_a_literal_php_array_of_a_generated_name_is_still_compared():
    assert not generated_by_name("time[0]") and not generated_by_name("ts[0]")


# ---- r13_55: a Playwright HAR opened through a link keeps its attachments -----------------------------------------------
@pytest.mark.parametrize("via", ["file-link", "folder-link"])
def test_attachments_are_read_beside_the_har_a_link_points_to(tmp_path, via):
    pw = tmp_path / "pw"
    pw.mkdir()
    (pw / "body-1.json").write_text('{"items":[1,2,3]}')
    e = get(f"{B}/api/items", 3, "", "Fetch", "application/json")
    e["response"]["content"].pop("text", None)
    e["response"]["content"]["_file"] = "body-1.json"
    _write(pw / "raw.har", har(get(f"{B}/a", 0), e))
    (tmp_path / "elsewhere").mkdir()
    if via == "file-link":
        src = tmp_path / "elsewhere" / "link.har"
        src.symlink_to(pw / "raw.har")
    else:
        (tmp_path / "elsewhere" / "pwlink").symlink_to(pw)
        src = tmp_path / "elsewhere" / "pwlink" / "raw.har"
    cp = _cli("redact", str(src), str(tmp_path / "t"), "--key-file", str(tmp_path / "k"))
    assert cp.returncode == 0
    body = json.loads((tmp_path / "t" / "tape.har").read_text())["log"]["entries"][1]["response"]["content"]
    assert '{"items":[1,2,3]}' in (body.get("text") or "")


# ---- r13_56: scan --json is JSON on stdout -------------------------------------------------------------------------------
def test_scan_json_stdout_is_json_and_the_summary_is_on_stderr(tmp_path):
    raw = _write(tmp_path / "raw.har", har(get(f"{B}/a", 0), get(f"{B}/k", 2, json.dumps(
        {"key": "sk_" "live_" + "9fQ2xLm7Pw4Zk8Rt3Vb6Nd1H"}), "Fetch", "application/json")))
    cp = _cli("scan", str(raw), "--json")
    found = json.loads(cp.stdout)
    assert isinstance(found, list) and found and "finding(s)" in cp.stderr


# ---- Fable class check of c69cac7..fa1524b --------------------------------------------------------------------------
def test_f1_a_value_hidden_in_part_without_its_hash_means_values_arent_checked(tmp_path):
    from trumanflow.record import redact_into
    h = har(get(f"{B}/a", 0), at(entry("POST", f"{B}/pay", post=J({"memo": "pay jane.doe@acme-corp.io now"}),
                                       post_mime="application/json", rtype="Fetch", body="{}"), 2))
    first = redact_into(h, {}, redact=True, key_file=str(tmp_path / "k1"), keep_fields=("memo",))
    other = tmp_path / "k2"
    other.write_text("cd" * 32)
    m = {}
    again = redact_into(json.loads(json.dumps(first)), m, redact=True, key_file=str(other), keep_fields=("memo",))
    d = tmp_path / "t"
    d.mkdir()
    m.pop("_key_path", None)
    m.pop("_rekeyed", None)
    (d / "tape.har").write_text(json.dumps(again))
    (d / "trumanflow.json").write_text(json.dumps(m))
    t = Tape.load(str(d), key_file=str(other))
    assert t.values_checked() is not True


def test_f1_a_secret_with_a_slash_in_a_path_doesnt_read_as_edited(tmp_path):
    from trumanflow.record import redact_into
    login = at(entry("POST", f"{B}/login", post="x=1", rtype="Fetch", body=json.dumps({"token": "Abc123xyz9Q/Def456uvw8Z"}),
                     mime="application/json"), 1)
    h = redact_into(har(login, at(entry("POST", f"{B}/files/Abc123xyz9Q/Def456uvw8Z/view", rtype="Fetch"), 2)), {},
                    redact=True, key_file=str(tmp_path / "k"))
    t = Tape(h, ".", key=bytes.fromhex(open(tmp_path / "k").read().strip()))
    assert t.unhashed_values() == 0


def test_f1_an_email_in_graphql_variables_is_compared_not_generated():
    from trumanflow.values import generated_shape
    assert not generated_shape("jane.doe@acme-corp.io", None, True, "variables.email")


def test_f2_check_on_a_folder_whose_tape_har_is_a_link(tmp_path):
    keys = {"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")}
    raw = _write(tmp_path / "raw.har", har(get(f"{B}/a", 0)))
    assert _cli("redact", str(raw), str(tmp_path / "real"), env=keys).returncode == 0
    (tmp_path / "folder").mkdir()
    (tmp_path / "folder" / "tape.har").symlink_to(tmp_path / "real" / "tape.har")
    from trumanflow.tape import sidecar_for
    assert sidecar_for(str(tmp_path / "folder")) == sidecar_for(str(tmp_path / "folder" / "tape.har"))


@pytest.mark.parametrize("q", ["variables=%7B%7D&variables=%7B%7D", "variables=%7B%7D&variables=x",
                               "extensions=%7B%7D&extensions=y"])
def test_f3_a_repeated_empty_graphql_value_doesnt_crash(q):
    t = Tape(har(get(f"{B}/a", 0), xhr(f"/graphql?operationName=Q&{q}", 3)), ".")
    t.match("GET", f"{B}/a", resource_type="Document")
    t.match("GET", f"{B}/graphql?operationName=Q&{q}", resource_type="XHR")
    assert diff(t, fail_on=("missed", "off-script"))["failed_on"] == []


@pytest.mark.parametrize("name", ["reg[plainPassword][first]", "password[first]", "form[password][second]",
                                  "pin[first]"])
def test_f4_a_value_under_a_credential_parent_is_a_credential(name):
    from urllib.parse import quote
    login = at(entry("POST", f"{B}/register", post=f"{quote(name)}=Zq7Hunter2abcXy&x=1",
                     post_mime="application/x-www-form-urlencoded", rtype="Document",
                     body="<p>you chose Zq7Hunter2abcXy</p>"), 1)
    h, _ = redact_har(har(login))
    assert "Zq7Hunter2abcXy" not in json.dumps(h)
    assert secret_field(name)


@pytest.mark.parametrize("flag,wire", [("user[notes]", "user%5Bnotes%5D"), ("notes[]", "notes%5B0%5D")])
def test_f4_redact_field_matches_bracketed_wire_names(tmp_path, flag, wire):
    raw = _write(tmp_path / "raw.har", har(get(f"{B}/a", 0), xhr(f"/q?{wire}=Zq7NotesValue9", 2)))
    cp = _cli("redact", str(raw), str(tmp_path / "t"), "--redact-field", flag,
              env={"TRUMANFLOW_KEY_DIR": str(tmp_path / "keys")})
    assert cp.returncode == 0 and "Zq7NotesValue9" not in (tmp_path / "t" / "tape.har").read_text()


def test_f5_replay_reads_attachments_beside_the_har_a_link_points_to(tmp_path):
    pw = tmp_path / "pw"
    pw.mkdir()
    (pw / "body-1.json").write_text('{"items":[1,2,3]}')
    e = get(f"{B}/api/items", 3, "", "Fetch", "application/json")
    e["response"]["content"].pop("text", None)
    e["response"]["content"]["_file"] = "body-1.json"
    _write(pw / "raw.har", har(get(f"{B}/a", 0), e))
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "link.har").symlink_to(pw / "raw.har")
    t = Tape.load(str(tmp_path / "elsewhere" / "link.har"))
    t.match("GET", f"{B}/a", resource_type="Document")
    assert t.match("GET", f"{B}/api/items", resource_type="Fetch").body == b'{"items":[1,2,3]}'
