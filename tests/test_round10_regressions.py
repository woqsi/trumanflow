"""QA round 10 white-box misses on a77b35d (woqsi/ops#57): a secret shape in a body over 1 MB with only a separator
escaped, a stripped tape.har beside a sealed sidecar, and lookalikes of the safe email domains. No Chrome."""

import json
import os
import re

import pytest
from helpers import entry, har
from test_pass_rule import B, J, _run, at, get
from test_round7_regressions import edit, tape_dir

import trumanflow.redact as redact_mod
from trumanflow.redact import Redactor, redact_har, safe_email
from trumanflow.scan import scan_har
from trumanflow.tape import Tape
from trumanflow.values import SEAL_NOTE

SMALL_CAP = 1_000_000  # the tests lower the full-depth limit (16 MB) to 1 MB: the same rule, quicker


@pytest.fixture(autouse=True)
def _small_cap(monkeypatch):
    monkeypatch.setattr(redact_mod, "FULL_SCAN_CHARS", SMALL_CAP)


AK = "Zk9/QmV4aW5nL3Rlc3Qva2V5LzEyMzQ1Njc4OTA="  # made up
SK = "sk_" "live_" + "4eC39HqLyjWDarjtT1zdp7dc"  # made up


@pytest.mark.parametrize("size", [1_000, SMALL_CAP + 100_000])
def test_r10_50_a_shape_with_only_a_separator_escaped_in_a_big_body(size):
    json_body = json.dumps({"pad": "x" * size, "conn": "AccountName=demo;AccountKey=" + AK}).replace("/", "\\/")
    js = "<p>" + "x" * size + "</p><script>var k='" + SK.replace("_", "\\u005f") + "';</script>"
    h, _ = redact_har(har(get(f"{B}/a", 0, js), get(f"{B}/cfg", 1, json_body, "Fetch", "application/json")))
    text = json.dumps(h)
    assert "4eC39HqLyjWDarjtT1zdp7dc" not in text and "QmV4aW5nL3Rlc3Qva2V5" not in text


def test_r10_50_deeper_layers_of_a_big_body_still_need_a_plain_run():
    """The documented limit: over 1 MB, more than one layer is undone only when a plain run of a value is there."""
    r = Redactor()
    r.secrets["Qx7V/w9Zp2Lm4Rt8K"] = "tfredacted-token-1"
    r._compile()
    pad = "x" * (SMALL_CAP + 10) + " "
    assert "Lm4Rt8K" not in r.scrub(pad + "Qx7V%252Fw9Zp2Lm4Rt8K")  # `/` escaped twice, letters plain: found
    assert "%2551%2578%2537" in r.scrub(pad + "%2551%2578%2537%2556")  # all escaped twice, no plain run: the limit


@pytest.mark.parametrize("change", ["ping", "status-0"])
def test_r10_60_a_stripped_har_beside_a_sealed_sidecar_is_broken(tmp_path, change):
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-1"}), post_mime="application/json",
                   rtype="Fetch", body="{}"), 3)
    folder, key = tape_dir(tmp_path, har(get(f"{B}/pay", 0), pay))

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not (isinstance(k, str) and k.startswith(("_tf", "_trumanflow")))}
        return [strip(v) for v in o] if isinstance(o, list) else o

    def go(h):
        clean = json.loads(re.sub(r"tfredacted-[a-z]+-\d+", "x", json.dumps(strip(h))))
        h.clear()
        h.update(clean)
        e = h["log"]["entries"][1]
        if change == "ping":
            e["_resourceType"] = "Ping"
        else:
            e["response"]["status"] = 0
    edit(folder, go)
    assert "seal" in json.load(open(os.path.join(folder, "trumanflow.json")))
    assert Tape.load(folder, key_file=key).seal == "broken"
    r = _run(folder, "--key-file", key, "--fail-on", "missed,off-script,values",
             agent="import os,urllib.request as u;u.urlopen(os.environ['TRUMANFLOW_BASE_URL']+'/pay')")
    assert r.returncode == 2 and SEAL_NOTE in r.stderr


def test_r10_60_a_plain_har_with_a_hand_made_sidecar_stays_plain(tmp_path):
    d = tmp_path / "t"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(har(get(f"{B}/a", 0))))
    (d / "trumanflow.json").write_text(json.dumps({"start_url": f"{B}/a"}))
    assert Tape.load(str(d)).seal == "none"


@pytest.mark.parametrize("addr,safe", [("jane.doe@datasentry.io", False), ("jane.doe@bigexample.com", False),
                                       ("jane.doe@acmew3.org", False), ("jane.doe@example.com", True),
                                       ("jane.doe@mail.example.com", True), ("x@sentry.io", True),
                                       ("tfredacted-email-1@redacted.invalid", True)])
def test_r10_61_safe_email_domains_are_whole_domains(addr, safe):
    assert safe_email(addr) is safe
    h, _ = redact_har(har(get(f"{B}/me", 0, f"<p>Signed in as {addr}</p>")))
    assert (addr in json.dumps(h)) is safe
    found = any(f["kind"] == "email" for f in scan_har(har(get(f"{B}/me", 0, f"<p>Signed in as {addr}</p>"))))
    assert found is (not safe)


# ---- Review pass over the round-10 fixes (2e51d2a..a598b4a) -------------------------------------------------------------
def _stripped_tape(tmp_path, drop=()):
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "acct-1"}), post_mime="application/json",
                   rtype="Fetch", body="{}"), 3)
    folder, key = tape_dir(tmp_path, har(get(f"{B}/pay", 0), pay))

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not (isinstance(k, str) and k.startswith(("_tf", "_trumanflow")))}
        return [strip(v) for v in o] if isinstance(o, list) else o
    p = os.path.join(folder, "tape.har")
    h = json.loads(re.sub(r"tfredacted-[a-z]+-\d+", "x", json.dumps(strip(json.load(open(p))))))
    json.dump(h, open(p, "w"))
    side = os.path.join(folder, "trumanflow.json")
    meta = json.load(open(side))
    for k in drop:
        meta.pop(k, None)
    json.dump(meta, open(side, "w"))
    return folder, key


def test_f5_1_a_bare_tape_har_path_beside_a_trumanflow_sidecar_is_checked(tmp_path):
    folder, key = _stripped_tape(tmp_path)
    assert Tape.load(os.path.join(folder, "tape.har"), key_file=key).seal == "broken"


def test_f5_1_a_sidecar_without_its_seal_and_tape_id_is_still_a_trace(tmp_path):
    folder, key = _stripped_tape(tmp_path, drop=("seal", "tape_id"))
    assert Tape.load(folder, key_file=key).seal == "broken"


def test_f5_1_an_untouched_bare_tape_har_still_checks_out(tmp_path):
    pay = at(entry("POST", f"{B}/api/transfer", post=J({"to": "a"}), post_mime="application/json", rtype="Fetch"), 3)
    folder, key = tape_dir(tmp_path, har(get(f"{B}/pay", 0), pay))
    assert Tape.load(os.path.join(folder, "tape.har"), key_file=key).seal == "ok"


def test_f5_3_no_secret_shapes_inside_an_inline_asset():
    r = Redactor()
    r.secrets["Zx9Yw8Vu7Ts6Rq5P"] = "tfredacted-token-1"
    r._compile()
    svg = 'url("data:image/svg+xml,%3Csvg%3E%3Cpath d=%22M250%20250%200%200%200%20135-220%20216%22/%3E%3C/svg%3E")'
    assert r.scrub(svg, personal=False) == svg
    out = r.scrub('<img src="data:image/png;base64,iVBORw0Zx9Yw8Vu7Ts6Rq5P"> card=4111%201111%201111%201111')
    assert "Zx9Yw8" not in out and "card=tfredacted-card-1" in out  # known values still hidden; shapes outside found


def test_f5_4_a_huge_body_of_escapes_stays_small_in_memory():
    from trumanflow.decode import Layers
    L = Layers("%41" * 2_000_000)
    assert L.texts[-1] == "A" * 2_000_000 and len(L.segs[1][0]) == 1  # one merged segment, not two million
    a, b = L.raw_span(1, 1_000_000, 1_000_002)
    assert (a, b) == (3_000_000, 3_000_006)


@pytest.mark.parametrize("dot", ["。", "．", "｡"])
def test_f5_ideographic_dot_isnt_a_safe_domain(dot):
    text = f"mail jane@example.com{dot}attacker.io now"
    h, _ = redact_har(har(get(f"{B}/me", 0, f"<p>{text}</p>")))
    assert "jane" not in json.dumps(h, ensure_ascii=False)
    assert any(f["kind"] == "email" for f in scan_har(har(get(f"{B}/me", 0, f"<p>{text}</p>"))))


@pytest.mark.parametrize("page", ['<script>cfg={пароль:"zedQuux7731pw"}</script>',
                                  '<script>cfg={"密码":"zedQuux7731pw"}</script>'])
def test_f5_a_non_latin_secret_name_in_a_js_literal_is_read(page):
    h, _ = redact_har(har(get(f"{B}/a", 0, page)))
    assert "zedQuux7731pw" not in json.dumps(h, ensure_ascii=False)


def test_r8_133_a_plain_hars_sidecar_with_completeness_is_still_plain(tmp_path):
    d = tmp_path / "plain"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(har(get(f"{B}/pay", 0))))
    (d / "trumanflow.json").write_text(json.dumps({"start_url": f"{B}/pay", "completeness": None}))
    key = tmp_path / "k"
    key.write_text("ab" * 32)
    assert Tape.load(str(d), key_file=str(key)).seal == "none"
