"""`scan` (contract §4): ACs 25 (scan half), 31, 32, 33, 34. Every secret here is made up."""

import json
import os
import urllib.request

import pytest
from helpers import entry, har
from test_redaction_contract import KEYS, PLANTED, planted_har

from trumanflow import redact
from trumanflow.cli import main
from trumanflow.scan import scan_har

HERE = os.path.dirname(__file__)
EXAMPLE = os.path.join(HERE, "..", "examples", "quotes-toscrape", "tape")
S = "https://shop.example.test"


def kinds_at(findings, where_part):
    return {f["kind"] for f in findings if where_part in f["where"]}


# ---- AC 25: each key shape on a raw tape -----------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(KEYS))
def test_ac25_scan_reports_each_key_shape_on_a_raw_tape(name):
    v = KEYS[name] if name != "azure" else f"AccountKey={KEYS[name]};"
    f = scan_har(har(entry(url=f"{S}/x", rtype="Fetch", mime="application/json", body=json.dumps({"k": v}))))
    assert any(x["severity"] == "high" for x in f), (name, f)


# ---- AC 31: every planted secret on a raw tape, in its class ----------------------------------------------------
EXPECTED = {  # planted name -> (severity, kind) scan must report on the raw tape
    "path_token": ("medium", "high-entropy"), "frag_token": ("high", "secret-named"),
    "header_token": ("high", "secret-named"), "gql_password": ("high", "secret-named"),
    "gql_ssn": ("high", "secret-named"), "gql_key": ("high", "secret-named"), "mp_secret": ("high", "secret-named"),
    "resp_accesskey": ("high", "secret-named"), "resp_refresh": ("high", "secret-named"),
    "resp_privkey": ("high", "secret-named"), "resp_client_secret": ("high", "secret-named"),
    "resp_es": ("high", "secret-named"), "resp_ru": ("high", "secret-named"), "attr_key": ("high", "secret-named"),
    "hidden_key": ("high", "secret-named"), "js_email": ("medium", "email"), "card_double": ("medium", "card-number"),
    "card_dots": ("medium", "card-number"), "password": ("high", "secret-named"), "short_pin": ("high", "secret-named"),
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_ac31_raw_planted_secret_reported_in_its_class(name):
    findings = scan_har(planted_har(), allow=None)
    sev, kind = EXPECTED[name]
    length = f"({len(PLANTED[name])} chars)"
    hits = [f for f in findings if f["kind"] == kind and f["severity"] == sev]
    assert hits, (name, sorted({(f["severity"], f["kind"]) for f in findings}))
    if kind != "secret-named":  # pattern finds report the value's own length
        assert any(f["value"] == length for f in hits) or kind == "high-entropy", (name, hits)


def test_ac31_redacted_planted_tape_is_clean_at_medium():
    h, _ = redact.redact_har(planted_har())
    assert scan_har(h, min_severity="medium") == []


# ---- AC 32: no noise on real tapes --------------------------------------------------------------------------------
def test_ac32_bundled_example_is_clean(capsys):
    assert main(["scan", EXAMPLE]) == 0


def test_ac32_operation_name_and_keep_fields_not_flagged(tmp_path):
    h = har(entry(url=f"{S}/graphql?operationName=Me&variables=%7B%7D", rtype="Fetch", mime="application/json", body="{}"),
            entry("POST", f"{S}/login", post="username=demo-user&session_hint=abc123longvalue", rtype="Document"))
    assert scan_har(h, keep_fields=("session_hint",), min_severity="medium") == []
    d = tmp_path / "t"
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps({"keep_fields": ["session_hint"]}))
    assert main(["scan", str(d)]) == 0


def _online(url):
    try:
        urllib.request.urlopen(url, timeout=5)
        return True
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.skipif(os.environ.get("TRUMANFLOW_OFFLINE") == "1", reason="offline run")
def test_ac32_books_toscrape_tape_is_clean(tmp_path):
    """Records books.toscrape.com (a public scraping sandbox) live; skipped when it can't be reached."""
    from test_pass_rule_e2e import HAVE_CHROME, open_and_wait
    if not HAVE_CHROME or not _online("http://books.toscrape.com/"):
        pytest.skip("needs Chrome and books.toscrape.com")
    import asyncio

    from trumanflow.record import record
    out = tmp_path / "books"

    async def until(port):
        await open_and_wait(port, "https://books.toscrape.com/catalogue/category/books/travel_2/index.html", 4)
    meta = asyncio.run(record(str(out), headless=True, until=until, log=lambda m: None))
    assert meta["scan"]["high"] == 0 and meta["scan"]["medium"] == 0, meta["scan"]
    assert main(["scan", str(out)]) == 0
    assert meta["completeness"]["unexplained"] == 0 and meta["completeness"]["bodies_lost"] == []  # AC 38 too


# ---- AC 33: independent of redaction ------------------------------------------------------------------------------
def test_ac33_scan_finds_key_shapes_with_redactions_patterns_emptied(monkeypatch):
    monkeypatch.setattr(redact, "KEY_RES", [])
    monkeypatch.setattr(redact, "KEY_PART_RES", [])
    monkeypatch.setattr(redact, "JWT_RE", redact.re.compile(r"(?!x)x"))
    h, _ = redact.redact_har(har(entry(url=f"{S}/x", rtype="Fetch", mime="application/json",
                                       body=json.dumps({"debug": list(KEYS.values())}))))
    found = {f["kind"] for f in scan_har(h)}
    assert {"huggingface", "gitlab-token", "npm-token", "sendgrid", "twilio", "stripe-webhook", "slack-webhook",
            "pem-private-key"} <= found, found


# ---- AC 34: every field that can hold a value --------------------------------------------------------------------
def test_ac34_every_har_field_is_scanned():
    k = "gh" "p_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    e = entry("POST", f"{S}/x?q={k}", post=None, rtype="Fetch", mime="application/json", body=json.dumps({"v": k}),
              req_headers={"X-Debug": k}, resp_headers={"Content-Type": "application/json", "X-Echo": k})
    e["request"]["cookies"] = [{"name": "c", "value": k}]
    e["request"]["queryString"] = [{"name": "q", "value": k}]
    e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded", "params": [{"name": "p", "value": k}]}
    e2 = entry("POST", f"{S}/y", post=f"t={k}", rtype="Fetch")
    e3 = entry(url="wss://shop.example.test/ws", rtype="WebSocket")
    e3["_webSocketMessages"] = [{"type": "receive", "data": json.dumps({"x": k})}]
    f = scan_har(har(e, e2, e3))
    wheres = " | ".join(x["where"] for x in f)
    for part in ("request.header X-Debug", "response.header X-Echo", "request.cookies", "request.url query",
                 "request.postData.params", "request.postData POST", "response.content", "websocket"):
        assert part in wheres, (part, wheres)


def test_scan_never_prints_values_and_allow_drops_by_value_or_location():
    k = "gh" "p_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    h = har(entry(url=f"{S}/app.js", rtype="Fetch", mime="application/json", body=json.dumps({"v": k})))
    f = scan_har(h)
    assert f and k not in json.dumps(f)
    assert scan_har(h, allow="gh" "p_") == [] and scan_har(h, allow=r"response\.content .*app\.js") == []
