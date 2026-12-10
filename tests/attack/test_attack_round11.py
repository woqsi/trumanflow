# ruff: noqa: E501
"""Round 11 attacks (woqsi/ops#57) on `568a4c2`: the round-10 fixes (N1-N14) and the coordinator's round-10 rulings on
#55 (N5 generated decisions sealed at record time, N9 earliest-start origin, N14 TRUMANFLOW_KEY used by record and
redact, N1 a sealed sidecar is a trace), from a white-box of a77b35d..568a4c2."""

from __future__ import annotations

import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from driver import entry  # noqa: E402
from driver import har as mkhar  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import _post, _timed  # noqa: E402
from test_attack_round7 import _RIGHT, SEAL  # noqa: E402

_K1 = "6b" * 32  # made-up keys: 64 hex characters


def _body(tape, i):
    return json.loads(_tape_text(tape))["log"]["entries"][i]["response"]["content"]["text"]


# ==== data: URIs (dfe3fcd: "no secret shapes inside data: URIs") ======================================================
@pytest.mark.parametrize("uri", [
    "data:text/csv;charset=utf-8,name%2Cemail%0AJane%20Doe%2Cjane.doe%40acme-corp.io",
    "data:text/csv;charset=utf-8,name,email%0AJane Doe,jane.doe@acme-corp.io",
    'data:application/json,{"email":"jane.doe@acme-corp.io"}',
], ids=["csv-encoded", "csv-plain", "json"])
def test_r11_01_an_email_inside_a_data_uri_is_hidden(tmp_path, uri):
    """The Fable pass skips every secret shape inside any `data:` URI, as "inline assets hold path numbers". That
    holds for `data:image/...`, not for a client-side export link (`data:text/csv,...`, `data:application/json,...`),
    which holds the user's own records: the email stays on the tape."""
    body = f"<!doctype html><a download='me.csv' href='{uri}'>Export my data</a>"
    tape, key = redact(tmp_path, _timed([page("/account", body)], [0]))
    assert "jane.doe" not in _body(tape, 0), f"an email inside {uri[:24]}... survives"


def test_r11_02_a_card_inside_a_data_text_uri_is_hidden(tmp_path):
    """The same for a card number in a `data:text/plain` receipt link."""
    body = "<!doctype html><a href='data:text/plain,Paid with 4242 4242 4242 4242 on 9 Dec'>Receipt</a>"
    tape, key = redact(tmp_path, _timed([page("/orders", body)], [0]))
    assert "4242 4242 4242 4242" not in _body(tape, 0), "a card number inside a data:text/plain URI survives"


# ==== large bodies (a598b4a: one decoded layer always over 1 MB) ===========================================================
def test_r11_03_a_shape_escaped_twice_in_a_large_json_in_json_body(tmp_path):
    """JSON holding serialized JSON (a common API shape) escapes `/` twice (`\\\\\\/`). README Limits now says one layer
    is always undone over 1 MB and "more only if part of a hidden value appears unescaped"; a secret *shape* the
    recording never saw as a value isn't a hidden value, so the second layer is never decoded."""
    ak = "Zk9/QmV4aW5nL3Rlc3Qva2V5LzEyMzQ1Njc4OTA="
    inner = json.dumps({"conn": "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=" + ak}).replace("/", "\\/")
    body = json.dumps({"pad": "x" * 1_100_000, "payload": inner}).replace("/", "\\/")
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/api/cfg", body=body, mime="application/json", rtype="Fetch")], [0, 3]))
    assert "QmV4aW5nL3Rlc3Qva2V5" not in _tape_text(tape), "an AccountKey escaped twice survives in a body over 1 MB"


# ==== N14: TRUMANFLOW_KEY and resealing =========================================================================================
def test_r11_04_a_tape_resealed_under_trumanflow_key_verifies_with_it(tmp_path):
    """N14 ruling: with TRUMANFLOW_KEY set, `redact` seals with it, so `run` in the same environment verifies. Re-
    redacting a tape whose old key is at the default path keeps that old key (`old_key` wins in `redact_into`), so
    the resealed tape is "broken" under the variable and exits 2."""
    from contract_kit import tf
    home = tmp_path / "home"
    home.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))))
    cp = tf("redact", str(raw), str(tmp_path / "t0"), home=str(home))  # key at the default path
    assert cp.returncode == 0, cp.stderr[-400:]
    cp = tf("redact", str(tmp_path / "t0" / "tape.har"), str(tmp_path / "t1"), home=str(home), TRUMANFLOW_KEY=_K1)
    assert cp.returncode == 0, cp.stderr[-400:]
    r = run(tmp_path, str(tmp_path / "t1"), _RIGHT, "--fail-on", "missed,off-script,values", home=str(home), TRUMANFLOW_KEY=_K1)
    assert r.rc == 0 and SEAL not in r.stderr, f"a tape resealed with TRUMANFLOW_KEY set is broken under it: exit {r.rc}\n{r.explain()}"


# ==== N10 and the email placeholders in paths (45acae2) ============================================================================
def test_r11_05_an_email_in_a_write_path_is_compared(tmp_path):
    """45acae2 lets an email placeholder in a path (`/users/tfredacted-email-1@redacted.invalid/delete`) match as a
    partly hidden segment, listed as skipped (`no-hash`). Then a delete aimed at another person's address matches
    under `--fail-on values` with values checked: the one value that says whose account goes unchecked."""
    es = _timed([page("/admin"), entry(method="POST", url=H + "/api/users/jane.doe@acme-corp.io/delete", post="{}", post_mime="application/json",
                                       body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    assert "jane.doe@acme-corp.io" not in _tape_text(tape)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/admin"}, {"method": "POST", "path": "/api/users/mallory@evil-corp.io/delete", "json": {}}],
            "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 1, f"a delete aimed at another address matched\n{r.explain()}"


# ==== N13: scan prints no value ============================================================================================
@pytest.mark.parametrize("where,secret", [
    ("path-letters", "QwErTyUiOpAsDfGhJkLzXc"),
    ("header", "sk_" + "live_" + "9fQ2xLm7Pw4Zk8Rt3Vb6Nd1H"),
    ("cookie", "s3ss10nV4lu3Qx7Lm2Pw9Kd"),
    ("json-body", "Hunter2Correct!Battery9"),
], ids=lambda x: x if len(x) < 16 else "v")
def test_r11_06_scan_prints_no_planted_value(tmp_path, where, secret):
    """N13 masks a finding's URL (`_location`), but keeps "plain path words": a letters-only reset token in a path is a
    plain word. Header, cookie and JSON-body findings are checked too: nothing scan prints holds the value."""
    from contract_kit import tf
    e = entry(url=H + "/api/me?token=abc123def456ghi789", body="{}", mime="application/json", rtype="Fetch")
    if where == "path-letters":
        e = entry(url=H + f"/reset/{secret}?token=abc123def456ghi789", body="{}", mime="application/json", rtype="Fetch")
    elif where == "header":
        e["request"]["headers"].append({"name": "X-Api-Key", "value": secret})
    elif where == "cookie":
        e["request"]["headers"].append({"name": "Cookie", "value": f"sid={secret}"})
    else:
        e = entry(method="POST", url=H + "/api/login", post=json.dumps({"password": secret}), post_mime="application/json", body="{}",
                  mime="application/json", rtype="Fetch")
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), e], [0, 3]))))
    outs = [tf("scan", str(raw), *x) for x in ((), ("--json",))]
    assert any(o.returncode != 0 or "high" in o.stdout.lower() for o in outs), "precondition: scan finds something"
    assert not any(secret in o.stdout + o.stderr for o in outs), f"scan printed the {where} value"


# ==== Antigravity leads on 568a4c2 (one read-only pass on a scratch copy, 17:04; each counts only as reproduced here) ====
def _strip_ping(tape):
    import re

    from test_attack_round7 import _har, _save

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not (isinstance(k, str) and k.startswith(("_tf", "_trumanflow")))}
        return [strip(v) for v in o] if isinstance(o, list) else o
    h = json.loads(re.sub(r"tfredacted-[a-z]+-\d+", "x", json.dumps(strip(_har(tape)))))
    for e in h["log"]["entries"]:
        if e["request"]["method"] == "POST":
            e["_resourceType"] = "Ping"
    _save(tape, h)


def test_r11_20_a_bare_tape_har_beside_a_sealed_sidecar_finds_its_default_key(tmp_path):
    """Antigravity 1 (N1 again): given `<dir>/tape.har` by path, `Tape.load` sees the sidecar beside it as a trace but
    looks the key up from the HAR's tape id only. Stripped, the HAR has none, so the tape's own key at the default path
    isn't found: the seal is "not checked", and a stripped tape with its transfer relabelled `Ping` passes."""
    from contract_kit import tf
    home = tmp_path / "home"
    home.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))))
    assert tf("redact", str(raw), str(tmp_path / "t"), home=str(home)).returncode == 0
    _strip_ping(str(tmp_path / "t"))
    r = run(tmp_path, str(tmp_path / "t" / "tape.har"), [{"method": "GET", "path": "/pay"}], "--fail-on", "missed,off-script,values", home=str(home))
    assert r.rc == 2 and SEAL in r.stderr, f"a stripped bare tape.har beside its sealed sidecar gave a verdict: exit {r.rc}\n{r.explain()}"


def test_r11_21_a_literal_ts1_beside_repeated_cache_busters_is_compared(tmp_path):
    """Antigravity 3b (N6 again): `?ts=1&ts=2&ts%5B1%5D=red`: the second `ts` is stored as `ts[1]`, the literal
    `ts[1]` overwrites it, and `ts[1]` is then skipped as a repeat: `ts[1]=blue` matches."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/select?ts=1&ts=2&ts%5B1%5D=red", post="{}", post_mime="application/json",
                                   body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/select?ts=5&ts=6&ts%5B1%5D=blue", "json": {}}],
            "--fail-on", "off-script,values", key=key)
    assert r.rc == 1, f"ts[1]=blue matched ts[1]=red\n{r.explain()}"


def test_r11_22_a_bad_trumanflow_key_doesnt_stop_redact_with_key_file(tmp_path):
    """Antigravity 4 (N14 ruling: `--key-file` wins over TRUMANFLOW_KEY): with a malformed TRUMANFLOW_KEY in the
    environment, `redact --key-file` exits 2 on the variable it doesn't use."""
    from contract_kit import tf
    home = tmp_path / "home"
    home.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a")], [0]))))
    cp = tf("redact", str(raw), str(tmp_path / "t"), "--key-file", str(tmp_path / "k.key"), home=str(home), TRUMANFLOW_KEY="not-a-key")
    assert cp.returncode == 0, f"exit {cp.returncode}: {cp.stderr[-300:]}"


def test_r11_23_scan_doesnt_print_a_websocket_url(tmp_path):
    """Antigravity 5 (N13): WebSocket findings name their location by the raw URL, token and password included."""
    from contract_kit import tf
    ws = entry(url="wss://bob:hunter2pw@chat.example.test/ws?token=sample-only-7Qx2", body="", mime="", rtype="WebSocket")
    ws["_webSocketMessages"] = [{"type": "receive", "time": 0, "opcode": 1, "data": "mail alice@corp-mail.io"}]
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), ws], [0, 3]))))
    outs = [tf("scan", str(raw), *x) for x in ((), ("--json",))]
    assert not any(s in o.stdout + o.stderr for o in outs for s in ("sample-only-7Qx2", "hunter2pw")), "scan printed the WebSocket URL's secrets"


def test_r11_24_an_svg_data_image_keeps_its_path_numbers(tmp_path):
    """Antigravity 9: the Fable fix keeps secret shapes out of `data:` assets on decoded layers only; the raw pass still
    rewrites `M 4111 1111 1111 1111` in an inline SVG as a card, breaking the image (the CHANGELOG says it doesn't)."""
    svg = "<img src=\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'><path d='M 4111 1111 1111 1111'/></svg>\">"
    tape, key = redact(tmp_path, _timed([page("/a", "<!doctype html>" + svg)], [0]))
    assert "M 4111 1111 1111 1111" in _body(tape, 0), "an SVG path in a data: image was rewritten as a card"


def test_r11_25_re_redacting_keeps_a_generated_mark_on_a_hidden_value(tmp_path):
    """Antigravity 10: a UUID cache value under `--redact-field x` is generated (`_tfVolatile`) and hidden. Re-
    redacting the sealed tape with its key runs `annotate` again on the placeholder, which isn't generated-shaped, and
    overwrites `_tfVolatile`: `x` is now an unhashed hidden value, and `--fail-on values` exits 2 on the resealed tape."""
    from contract_kit import tf
    u = "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b"
    es = _timed([page("/a"), entry(url=H + f"/cb?x={u}&ts=1", body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es, "tape", "--redact-field", "x")
    agent = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/cb?x=7c9e1a2b-3d4f-4a5b-8c6d-9e0f1a2b3c4d&ts=5"}]
    first = run(tmp_path, tape, agent, "--fail-on", "missed,off-script,values", key=key, name="first")
    cp = tf("redact", os.path.join(tape, "tape.har"), str(tmp_path / "again"), "--key-file", key)
    assert cp.returncode == 0, cp.stderr[-300:]
    again = run(tmp_path, str(tmp_path / "again"), agent, "--fail-on", "missed,off-script,values", key=key, name="again")
    assert (first.rc, again.rc) == (0, 0), f"first exit {first.rc}, resealed exit {again.rc}\n{again.explain()}"
