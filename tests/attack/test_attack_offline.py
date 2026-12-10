"""Attacks that need no Chrome: hand-made HAR files against `scan`, `redact`, the HTTP replay, matching and exit
codes. Most are new since the QA review (woqsi/ops#57). Hosts are *.example.test; nothing touches a network.
Where the 0.1.0 contract took one of these over (scan fields, Playwright attach, protocol-relative URLs, keyed
matching), the test moved to tests/test_contract_*.py.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest
from driver import entry, har, tf, write_tape

from trumanflow.redact import redact_har
from trumanflow.replay_http import HTTPReplay
from trumanflow.tape import Tape

H = "https://shop.example.test"


# ---- exit codes: 1 means "the agent left the path" (run) or "found secrets" (scan). A crash must not say that.
def test_bad_ignore_regex_is_an_error_not_a_fail(tmp_path):
    tape = write_tape(str(tmp_path / "t"), har(entry(url=H + "/")), H + "/")
    r = tf("run", tape, "--mode", "http", "--ignore", "(", "--", "true")
    assert r.returncode == 2, f"exit {r.returncode} (1 reads as 'agent left the path' in CI)\n{r.stderr[-400:]}"
    assert "Traceback" not in r.stderr


def test_har_entry_without_response_is_an_error_not_a_fail(tmp_path):
    p = tmp_path / "bad.har"
    p.write_text(json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": H + "/"}}]}}))
    r = tf("run", str(p), "--mode", "http", "--", "true")
    assert r.returncode == 2, f"exit {r.returncode} (1 reads as 'agent left the path')\n{r.stderr[-400:]}"
    assert "Traceback" not in r.stderr


def test_scan_of_a_broken_har_is_an_error_not_a_finding(tmp_path):
    p = tmp_path / "bad.har"
    p.write_text(json.dumps({"log": {"entries": [{"request": {"method": "GET"}}]}}))
    r = tf("scan", str(p))
    assert r.returncode in (0, 2) and "Traceback" not in r.stderr, (r.returncode, r.stderr[-400:])


# ---- scan ----------------------------------------------------------------------------------------------------
# README: "redacts ... phone numbers". M1-M7 admit no phone formats, so an international number with a + prefix
# must go. A bare 10-digit run isn't promised (it can't be told from an order id).
@pytest.mark.parametrize("phone", ["+1-415-555-0134", "(415) 555-0134", "415.555.0134", "+44 20 7946 0958",
                                   "+91 98765 43210",
                                   pytest.param("4155550134", marks=pytest.mark.xfail(
                                       strict=False, reason="not promised: digits-only, can't be told from an id"))])
def test_phone_numbers_in_page_text_are_redacted(phone):
    h, _ = redact_har(har(entry(url=H + "/me", body=f"<p>Call me on {phone}</p>")))
    assert phone not in h["log"]["entries"][0]["response"]["content"]["text"]


# ---- redact ----------------------------------------------------------------------------------------------------
def test_redact_handles_params_without_text():
    e = entry(method="POST", url=H + "/login", status=302)
    e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded",
                                "params": [{"name": "password", "value": "Zq8-not-real-Pw-71"}]}
    h, _ = redact_har(har(e))
    assert "Zq8-not-real-Pw-71" not in json.dumps(h)


def test_redact_is_idempotent():
    h1, _ = redact_har(har(entry(method="POST", url=H + "/login", post="user=jane-qa&password=Zq8-not-real-Pw-71",
                                 body="<p>hello jane-qa</p>",
                                 req_headers={"Cookie": "sid=abc123def456ghi789"})))
    once = json.dumps(h1, sort_keys=True)
    h2, counts = redact_har(json.loads(once))
    assert json.dumps(h2, sort_keys=True) == once


# ---- matching ----------------------------------------------------------------------------------------------------
def _cart_tape(redact: bool):
    h = har(entry(method="POST", url=H + "/api/cart", post="item=apple-01", body='{"cart":"apple-01"}',
                  mime="application/json", rtype="Fetch"),
            entry(method="POST", url=H + "/api/cart", post="item=pear-02", body='{"cart":"pear-02"}',
                  mime="application/json", rtype="Fetch"))
    if redact:
        h, _ = redact_har(h)
    return Tape(h)


def test_same_path_different_body_gets_its_own_answer_unredacted():
    t = _cart_tape(redact=False)
    r = t.match("POST", H + "/api/cart", "item=pear-02", "application/x-www-form-urlencoded", "Fetch")
    assert r.body == b'{"cart":"pear-02"}'


def test_strict_rejects_other_values_when_values_are_kept():
    h = har(entry(method="POST", url=H + "/api/transfer", post='{"to":"acct-7781","amount":"25.00"}',
                  post_mime="application/json", body='{"ok":true}', mime="application/json", rtype="Fetch"))
    t = Tape(h, strict=True)
    assert t.match("POST", H + "/api/transfer", '{"to":"acct-0000","amount":"99999.00"}', "application/json") is None


# ---- HTTP replay (serve / run --mode http) -------------------------------------------------------------------------
@pytest.fixture
def http_replay():
    h = har(entry(url="https://api.example.test/list", mime="application/json", rtype="Fetch",
                  body=json.dumps({"next": "https://api.example.test/page2", "esc": "https:\\/\\/api.example.test\\/page3",
                                   "rel": "//api.example.test/page4"}).replace("\\\\/", "\\/")),
            entry(url="https://api.example.test/page2", mime="application/json", body="{}", rtype="Fetch"))
    srv = HTTPReplay(Tape(h), 0, "https://api.example.test")
    srv.start()
    yield srv
    srv.stop()


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_http_replay_rewrites_absolute_and_json_escaped_urls(http_replay):
    st, body = _get(http_replay.base_url + "/list")
    assert st == 200 and "https://api.example.test/page2" not in body and "https:\\/\\/api.example.test" not in body


def test_http_replay_never_proxies_unrecorded_origins(http_replay):
    proxy = urllib.request.ProxyHandler({"http": http_replay.base_url})
    op = urllib.request.build_opener(proxy)
    try:
        r = op.open("http://unrecorded.example.test/secret", timeout=5)
        st, body = r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        st, body = e.code, e.read().decode()
    assert st == 404 and "not in replay" in body
    st, body = _get(http_replay.base_url + "/_tf/unrecorded.example.test/x")
    assert st == 404 and "not in replay" in body
