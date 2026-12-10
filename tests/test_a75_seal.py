"""A7.5 (woqsi/ops#55, 9 Dec): the seal covers everything except a short allowlist; a broken seal under any
--fail-on or --strict exits 2; `record` always seals, --no-redact included; `redact` reseals an older seal once.
No Chrome."""

import copy
import hashlib
import json
import os

import pytest
from helpers import entry, har
from test_pass_rule import B, J, _run, at, get
from test_round7_regressions import edit, tape_dir

from trumanflow import values
from trumanflow.record import redact_into
from trumanflow.tape import Tape

AGENT = "import os,urllib.request as u;u.urlopen(os.environ['TRUMANFLOW_BASE_URL']+'/')"


def _tape(tmp_path, **kw):
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-1"}), post_mime="application/json",
                   rtype="Fetch", body='{"ok":true}'), 3)
    return tape_dir(tmp_path, har(get(f"{B}/", 0, "<p>home</p>"), pay), **kw)


def _set_header(e, where, name, value):
    hs = e[where].setdefault("headers", [])
    hs[:] = [h for h in hs if h["name"].lower() != name.lower()] + [{"name": name, "value": value}]


# ---- A: what the seal covers -----------------------------------------------------------------------------------------
BREAKS = {
    "location": lambda h: _set_header(h["log"]["entries"][0], "response", "Location", "https://evil.example/"),
    "set-cookie": lambda h: _set_header(h["log"]["entries"][0], "response", "Set-Cookie", "role=admin"),
    "redirect-url": lambda h: h["log"]["entries"][0]["response"].update(redirectURL="/elsewhere"),
    "status-text": lambda h: h["log"]["entries"][0]["response"].update(statusText="Teapot"),
    "request-header": lambda h: _set_header(h["log"]["entries"][1], "request", "X-Anything", "1"),
    "query-string": lambda h: h["log"]["entries"][0]["request"].update(queryString=[{"name": "a", "value": "1"}]),
    "mime": lambda h: h["log"]["entries"][0]["response"]["content"].update(mimeType="application/json"),
    "file": lambda h: h["log"]["entries"][0]["response"]["content"].update(_file="x.html"),
    "unknown-key": lambda h: h["log"]["entries"][1].update(_somethingNew=1),
    "tf-from": lambda h: h["log"]["entries"][1].update(_tfFrom="netlog"),
    "timings": lambda h: h["log"]["entries"][0].update(timings={"wait": 99}),
    "log-key": lambda h: h["log"].update(_extra="x"),
    "log-version": lambda h: h["log"].update(version="9.9"),
    "unsealed-flag": lambda h: h["log"].update(_tfUnsealed=True),  # it turns the tape's checks off
}
KEEPS = {
    "response-text": lambda h: h["log"]["entries"][0]["response"]["content"].update(text="<p>edited</p>"),
    "encoding": lambda h: h["log"]["entries"][0]["response"]["content"].update(encoding="base64",
                                                                              text="PHA+aGk8L3A+"),
    "content-size": lambda h: h["log"]["entries"][0]["response"]["content"].update(size=12345),
    "compression": lambda h: h["log"]["entries"][0]["response"]["content"].update(compression=7),
    "body-size": lambda h: h["log"]["entries"][0]["response"].update(bodySize=4321),
    "transfer-size": lambda h: h["log"]["entries"][0]["response"].update(_transferSize=99),
    "comment": lambda h: [h["log"]["entries"][0].update(comment="note"), h["log"].update(comment="note")],
    "creator": lambda h: h["log"].update(creator={"name": "x", "version": "1"}),
    "pages": lambda h: h["log"].update(pages=[{"id": "p", "title": "t"}]),
    "order": lambda h: h["log"]["entries"].reverse(),
}


@pytest.mark.parametrize("change", sorted(BREAKS))
def test_a75_any_field_outside_the_allowlist_breaks_the_seal(tmp_path, change):
    folder, key = _tape(tmp_path)
    edit(folder, BREAKS[change])
    assert Tape.load(folder, key_file=key).seal == "broken"


@pytest.mark.parametrize("change", sorted(KEEPS))
def test_a75_the_allowlist_keeps_the_seal(tmp_path, change):
    folder, key = _tape(tmp_path)
    edit(folder, KEEPS[change])
    assert Tape.load(folder, key_file=key).seal == "ok"


def test_a75_websocket_message_data_is_allowlisted_but_the_rest_of_a_message_is_not(tmp_path):
    h = har(get(f"{B}/", 0))
    h["log"]["entries"][0]["_webSocketMessages"] = [{"type": "receive", "time": 1, "opcode": 1, "data": "hi"}]
    folder, key = tape_dir(tmp_path, h)
    edit(folder, lambda x: x["log"]["entries"][0]["_webSocketMessages"][0].update(data="edited"))
    assert Tape.load(folder, key_file=key).seal == "ok"
    edit(folder, lambda x: x["log"]["entries"][0]["_webSocketMessages"][0].update(type="send"))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_a75_the_sidecar_start_url_is_sealed(tmp_path):
    folder, key = _tape(tmp_path)
    side = os.path.join(folder, "trumanflow.json")
    meta = json.load(open(side))
    meta["start_url"] = "https://evil.example/"
    json.dump(meta, open(side, "w"))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_a75_sidecar_fields_a_run_doesnt_read_stay_free(tmp_path):
    folder, key = _tape(tmp_path)
    side = os.path.join(folder, "trumanflow.json")
    meta = json.load(open(side))
    meta.update(scan={"high": 0}, redacted={"cookie": 9}, completeness=None)
    json.dump(meta, open(side, "w"))
    assert Tape.load(folder, key_file=key).seal == "ok"


def test_a75_a_bare_tape_har_checks_its_own_copy(tmp_path):
    folder, key = _tape(tmp_path)
    bare = os.path.join(folder, "tape.har")
    assert Tape.load(bare, key_file=key).seal == "ok"
    edit(folder, BREAKS["location"])
    assert Tape.load(bare, key_file=key).seal == "broken"


def test_a75_trimming_an_unmarked_non_step_keeps_the_seal_and_removing_a_step_doesnt(tmp_path):
    img = entry("GET", f"{B}/logo.png", rtype="Image", body="")
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "a"}), post_mime="application/json", rtype="Fetch"), 3)
    folder, key = tape_dir(tmp_path, har(get(f"{B}/", 0), at(img, 1), pay))
    edit(folder, lambda h: h["log"]["entries"].pop(1))
    assert Tape.load(folder, key_file=key).seal == "ok"
    edit(folder, lambda h: h["log"]["entries"].pop(1))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_a75_the_seal_itself_is_version_3(tmp_path):
    folder, _ = _tape(tmp_path)
    meta = json.load(open(os.path.join(folder, "trumanflow.json")))
    h = json.load(open(os.path.join(folder, "tape.har")))
    assert meta["seal"]["v"] == 3 and h["log"]["_tfSeal"]["v"] == 3
    assert meta["seal"]["mac"] != h["log"]["_tfSeal"]["mac"]  # the sidecar's also covers its start_url


# ---- A: redact reseals an older (version-2) seal once -----------------------------------------------------------------
def _v2_seal(key, h):
    log = h["log"]
    log.pop("_tfSeal", None)
    rows = sorted([values._entry_digest_v2(key, e), values._required(e)] for e in log["entries"])
    mac = values._seal_mac_v2(key, log.get("_tfTapeId"), log.get("_tfHashSecrets"), rows)
    log["_tfSeal"] = {"alg": values.SEAL_ALG, "v": 2, "entries": rows, "mac": mac}
    return log["_tfSeal"]


def test_a75_a_version_2_seal_doesnt_verify_for_a_run_but_redact_reseals_it_keeping_marks(tmp_path):
    folder, key_file = tape_dir(tmp_path, har(get(f"{B}/", 0), at(entry("GET", f"{B}/api/s?city=bos", rtype="XHR"), 2),
                                             at(entry("GET", f"{B}/api/s?city=bost", rtype="XHR"), 2.2),
                                             at(entry("GET", f"{B}/api/s?city=boston", rtype="XHR"), 2.4)))
    key = values.parse_key(open(key_file).read())
    h = json.load(open(os.path.join(folder, "tape.har")))
    marks = [e.get("_tfChain") for e in h["log"]["entries"]]
    assert any(marks)
    s = _v2_seal(key, h)
    meta = json.load(open(os.path.join(folder, "trumanflow.json")))
    meta["seal"] = copy.deepcopy(s)
    json.dump(h, open(os.path.join(folder, "tape.har"), "w"))
    json.dump(meta, open(os.path.join(folder, "trumanflow.json"), "w"))
    assert Tape.load(folder, key_file=key_file).seal == "broken"  # runs check version 3 only
    m2 = {}
    again = redact_into(copy.deepcopy(h), m2, redact=True, key_file=key_file)
    assert [e.get("_tfChain") for e in again["log"]["entries"]] == marks
    assert m2["seal"]["v"] == 3 and values.seal_ok(key, again, m2, sidecar=True)


def test_a75_an_edited_version_2_tape_is_not_resealed_with_its_marks(tmp_path):
    folder, key_file = tape_dir(tmp_path, har(get(f"{B}/", 0), at(entry("GET", f"{B}/api/s?city=bos", rtype="XHR"), 2),
                                             at(entry("GET", f"{B}/api/s?city=bost", rtype="XHR"), 2.2),
                                             at(entry("GET", f"{B}/api/s?city=boston", rtype="XHR"), 2.4)))
    key = values.parse_key(open(key_file).read())
    h = json.load(open(os.path.join(folder, "tape.har")))
    _v2_seal(key, h)
    h["log"]["entries"][1]["_resourceType"] = "Ping"
    again = redact_into(copy.deepcopy(h), {}, redact=True, key_file=key_file)
    assert not any(e.get("_tfChain") for e in again["log"]["entries"])


def test_a75_a_forged_version_2_seal_is_not_accepted_for_resealing(tmp_path):
    folder, key_file = _tape(tmp_path)
    h = json.load(open(os.path.join(folder, "tape.har")))
    _v2_seal(hashlib.sha256(b"other").digest(), h)
    k = values.parse_key(open(key_file).read())
    assert not values.seal_ok(k, h, {}, older=True)


# ---- Bug 3: a broken seal under any --fail-on or --strict exits 2 -----------------------------------------------------
@pytest.mark.parametrize("flags", [("--fail-on", k) for k in ("missed", "off-script", "order", "fields", "query",
                                                               "folded", "values", "any")] + [("--strict",)])
def test_a75_a_broken_seal_with_any_verdict_flag_exits_2(tmp_path, flags):
    folder, key = _tape(tmp_path)
    edit(folder, lambda h: h["log"]["entries"][1].update(_resourceType="Ping"))
    r = _run(folder, "--key-file", key, *flags, agent=AGENT)
    assert r.returncode == 2 and values.SEAL_NOTE in r.stderr and "Traceback" not in r.stderr, flags


def test_a75_a_broken_seal_with_fail_on_none_exits_0_with_the_warning(tmp_path):
    folder, key = _tape(tmp_path)
    edit(folder, lambda h: h["log"]["entries"][1].update(_resourceType="Ping"))
    r = _run(folder, "--key-file", key, "--fail-on", "none", agent=AGENT)
    assert r.returncode == 0 and values.SEAL_NOTE in r.stderr
    assert "tape changed since it was sealed" in r.stdout.strip().splitlines()[-1]


# ---- Bug 4: record always seals, --no-redact included -----------------------------------------------------------------
def test_a75_a_no_redact_tape_is_sealed_and_checks_out(tmp_path):
    key_file = str(tmp_path / "k")
    meta = {"start_url": f"{B}/"}
    h = redact_into(har(get(f"{B}/", 0), at(entry("GET", f"{B}/api/s?q=1", rtype="XHR"), 2)), meta, redact=False,
                    key_file=key_file)
    assert os.path.exists(key_file) and meta.pop("_key_path") == key_file
    d = tmp_path / "t"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps(meta))
    t = Tape.load(str(d), key_file=key_file)
    assert t.seal == "ok" and not t.redacted
    edit(str(d), lambda x: x["log"]["entries"][1].update(_resourceType="Ping"))
    assert Tape.load(str(d), key_file=key_file).seal == "broken"


def test_a75_a_no_redact_tape_without_a_key_file_gets_a_default_key(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "keys"))
    meta = {}
    redact_into(har(get(f"{B}/", 0)), meta, redact=False)
    assert meta["_key_path"].startswith(str(tmp_path / "keys")) and os.path.exists(meta["_key_path"])


def test_a75_an_unsealed_flag_in_the_file_is_never_honoured(tmp_path, monkeypatch):
    folder, key = _tape(tmp_path)
    os.remove(key)
    monkeypatch.setenv("TRUMANFLOW_KEY_DIR", str(tmp_path / "no-keys"))
    monkeypatch.delenv("TRUMANFLOW_KEY", raising=False)
    edit(folder, lambda h: h["log"].update(_tfUnsealed=True))
    t = Tape.load(folder)
    assert t.seal == "unchecked" and not t.har["log"].get("_tfUnsealed")
