# ruff: noqa: E501
"""Phase 2 white-box attacks on sprint1/eng @ 3e55873 (woqsi/ops#57). Fresh holes found by reading the code:
chain folding, generated-value detection, canonical comparison, the new redaction classes and scan detectors,
and HTTP-replay robustness. Hand-made HARs, `trumanflow redact --key-file`, then `run --mode http`, so no Chrome.

Each test states the false PASS, false FAIL or break it catches. Round 1 found six contract holes; the coordinator
closed them as Amendment A1 (woqsi/ops#55, comment 7487497098), and the tests below cite the A1 line they check.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import field_names, has_field, http_agent, run_cli, tf  # noqa: E402
from driver import entry, har  # noqa: E402

H = "https://app.example.test"
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _at(es, start: dt.datetime = NOW, gap: float = 3.0, dur_ms: int = 100):
    """Sequential timings: entry i starts `gap` seconds after entry i-1 started."""
    for i, e in enumerate(es):
        t = start + dt.timedelta(seconds=gap * i)
        e["startedDateTime"] = t.isoformat().replace("+00:00", "Z")
        e["time"] = dur_ms
    return es


def _tape(tmp, es, *redact_args) -> tuple[str, str]:
    raw = tmp / "raw.har"
    raw.write_text(json.dumps(har(*es)))
    key = str(tmp / "k.key")
    r = tf("redact", str(raw), str(tmp / "tape"), "--key-file", key, *redact_args)
    assert r.returncode == 0, r.stdout + r.stderr
    return str(tmp / "tape"), key


def _run(tmp, tape, key, script, *extra, name="run"):
    p = tmp / f"{name}.json"
    p.write_text(json.dumps(script, ensure_ascii=False))
    d = tmp / name
    d.mkdir(exist_ok=True)
    return run_cli(tape, http_agent(str(p)), "--key-file", key, *extra, mode="http", tmp=str(d))


def _vd(r, path):
    return field_names([v for v in r.report.get("value_differences") or [] if path in str(v.get("url"))])


def page(path="/app", body="<!doctype html><title>app</title><p>app</p>"):
    return entry(url=H + path, body=body, rtype="Document")


def post(path, obj, body='{"ok":true}'):
    return entry(method="POST", url=H + path, post=json.dumps(obj), post_mime="application/json", body=body,
                 mime="application/json", rtype="Fetch")


# ---- 1. chains fold writes and fast pagination ------------------------------------------------------------------------
@pytest.mark.parametrize("method", ["DELETE", "POST"])
def test_p2_01_chain_folding_never_hides_a_write(tmp_path, method):
    """False PASS (A1.1: only GET and HEAD chains fold). Agent deletes item 2 (wrong), then item 1 (right), within
    2 s: as a chain the wrong write would be 'folded' and the run MATCHED."""
    es = _at([page(), entry(method=method, url=H + "/api/item?id=1", body='{"ok":true}', mime="application/json",
                            rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/app"}, {"method": method, "path": "/api/item?id=2"},
                                   {"method": method, "path": "/api/item?id=1"}], "--fail-on", "off-script")
    assert r.rc == 1 and r.fd.get("kind") == "off-script", f"a {method} to the wrong item was folded away\n{r.explain()}"


def test_p2_02_fast_pagination_that_returns_to_a_recorded_page(tmp_path):
    """False PASS (A1.6c, A2.5: a not-on-tape agent member folds only in a typing chain). Human: page 1, then page 2
    (3 s apart). Agent pages 1-2-3-4-5 fast, then back to 2: pages 3-5 aren't on the tape and 2-3-4-5 aren't
    prefix-related, so they're off-script."""
    es = _at([page("/list?page=1"), page("/list?page=2")])
    tape, key = _tape(tmp_path, es)
    script = [{"method": "GET", "path": f"/list?page={n}"} for n in (1, 2, 3, 4, 5, 2)]
    r = _run(tmp_path, tape, key, script, "--fail-on", "off-script")
    assert r.rc == 1, f"pages 3-5 the human never saw were folded away\n{r.explain()}"


def test_p2_03_digit_only_autocomplete_still_folds(tmp_path):
    """Guard (the digit rule was dropped so typed ZIP codes fold): human typed 9, 94, 941, 9410, 94103 quickly; the
    agent fills 94103 at once."""
    es = _at([page()] + [entry(url=H + f"/api/zip?q={z}", body='{"z":1}', mime="application/json", rtype="Fetch")
                         for z in ("9", "94", "941", "9410", "94103")], gap=0.3)
    es[0]["startedDateTime"] = (NOW - dt.timedelta(seconds=5)).isoformat().replace("+00:00", "Z")
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/app"}, {"method": "GET", "path": "/api/zip?q=94103"}],
             "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


# ---- 2. "generated" values that are data: false PASS paths ----------------------------------------------------------------
def test_p2_04_body_field_named_time_is_compared(tmp_path):
    """False PASS (A1.2: cache-buster names apply to query parameters only). A booking's `time` is data: 09:00
    instead of 15:00 must be a values divergence."""
    es = _at([page("/book"), post("/api/book", {"date": "2026-12-24", "time": "15:00", "party": "4"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/book"},
                                   {"method": "POST", "path": "/api/book", "json": {"date": "2026-12-24", "time": "09:00", "party": "4"}}],
             "--fail-on", "values")
    assert r.rc == 1 and has_field(_vd(r, "/api/book"), "time"), r.explain()


@pytest.mark.parametrize("field,recorded,agent", [
    ("address", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bc1q9h7garjunnqdtm2u3wq4xrpd5kj0jvjy2u5c3e"),
    ("gift_code", "WINTER-2026-GIFT-7Q4M", "SUMMER-2025-GIFT-2K9P"),
], ids=["crypto-address", "gift-code"])
def test_p2_05_typed_value_with_a_random_shape_is_compared(tmp_path, field, recorded, agent):
    """False PASS (A1.3: the entropy shape counts as generated only in GET/HEAD query values). A wallet address or
    gift code typed into a form is compared."""
    es = _at([page("/send"), post("/api/send", {field: recorded, "amount": "0.5"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/send"},
                                   {"method": "POST", "path": "/api/send", "json": {field: agent, "amount": "0.5"}}],
             "--fail-on", "values")
    assert r.rc == 1 and has_field(_vd(r, "/api/send"), field), f"a different {field} MATCHED\n{r.explain()}"


def test_p2_06_typed_same_day_slot_is_compared(tmp_path):
    """False PASS (A1.4: a date or time is generated only within ±10 min of the request). A slot 5 h ahead that the
    person picked is data."""
    slot = (NOW + dt.timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M")
    other = (NOW + dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M")
    es = _at([page("/clinic"), post("/api/appointment", {"slot": slot, "doctor": "dr-lee"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/clinic"},
                                   {"method": "POST", "path": "/api/appointment", "json": {"slot": other, "doctor": "dr-lee"}}],
             "--fail-on", "values")
    assert r.rc == 1 and has_field(_vd(r, "/api/appointment"), "slot"), r.explain()


def test_p2_07_uuid_shown_in_upper_case_is_data(tmp_path):
    """False PASS (A1.5: the seen-check is case-insensitive for UUID and hex). The site lists upper-case UUIDs, the
    page sends them lower-cased: the recipient is data, so a wrong one is a values divergence."""
    a, b = "7F1C2E3A-4B5D-4E6F-8A9B-0C1D2E3F4A5B", "9A8B7C6D-5E4F-4A3B-9C2D-1E0F9A8B7C6D"
    es = _at([page("/pay"), entry(url=H + "/api/recipients", body=json.dumps([{"ID": a}, {"ID": b}]),
                                  mime="application/json", rtype="Fetch"),
              post("/api/transfer", {"recipient_id": a.lower(), "amount": "25.00"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/pay"}, {"method": "GET", "path": "/api/recipients"},
                                   {"method": "POST", "path": "/api/transfer", "json": {"recipient_id": b.lower(), "amount": "25.00"}}],
             "--fail-on", "values")
    assert r.rc == 1 and has_field(_vd(r, "/api/transfer"), "recipient_id"), r.explain()


# ---- 3. canonical comparison ----------------------------------------------------------------------------------------------
def test_p2_08_non_ascii_digits_are_not_the_same_number(tmp_path):
    """Guard (held on 3e55873). Full-width "１０００" must not compare equal to "1000": the contract's plain-number
    rule is ASCII -?\\d+(\\.\\d+)?, and Python's \\d matches any Unicode digit."""
    es = _at([page("/pay"), post("/api/transfer", {"amount": "1000", "to": "acct-7781"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/pay"},
                                   {"method": "POST", "path": "/api/transfer", "json": {"amount": "１０００", "to": "acct-7781"}}],
             "--fail-on", "values")
    assert r.rc == 1 and has_field(_vd(r, "/api/transfer"), "amount"), r.explain()


# ---- 4. redaction that changes what the agent sees -----------------------------------------------------------------------
def test_p2_09_card_pattern_leaves_json_floats_alone(tmp_path):
    """Break. The card pattern now allows dots as separators, so a Luhn-valid float in a JSON response
    (0.47635320869933495) is replaced by an unquoted placeholder: the response is no longer valid JSON."""
    body = json.dumps({"score": 0.47635320869933495, "ok": True})
    es = _at([page(), entry(url=H + "/api/score", body=body, mime="application/json", rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    t = json.loads(open(os.path.join(tape, "tape.har"), encoding="utf-8").read())
    text = next(e["response"]["content"]["text"] for e in t["log"]["entries"] if e["request"]["url"].endswith("/api/score"))
    assert json.loads(text)["score"] == 0.47635320869933495, f"the float was rewritten: {text}"


def test_p2_10_author_is_not_a_secret(tmp_path):
    """Break (fidelity). The response secret-name pattern has `auth` with no word boundary, so `author` is a secret
    key: the author's name is replaced in every page that shows it."""
    es = _at([entry(url=H + "/api/quote/1", body=json.dumps({"text": "Be yourself.", "author": "Oscar Wilde"}),
                    mime="application/json", rtype="Fetch"),
              page("/quote/1", "<!doctype html><p>Be yourself. by Oscar Wilde</p>")])
    tape, key = _tape(tmp_path, es)
    text = open(os.path.join(tape, "tape.har"), encoding="utf-8").read()
    assert "Oscar Wilde" in text, "an author's name was redacted as a secret"


@pytest.mark.parametrize("field,value,shown", [("city", "Boston", "Hotels in Boston"),
                                               ("product_name", "laptop", "Results for laptop")])
def test_p2_11_a_sensitive_word_name_does_not_erase_page_text(tmp_path, field, value, shown):
    """Break, fidelity (A1.7: personal names are hidden in the request only). `city=Boston` or `product_name=laptop`
    posted must leave "Boston" and "laptop" readable in page text and URLs."""
    es = _at([page("/hotels"), entry(method="POST", url=H + "/hotels/search", post=f"{field}={value}",
                                     body=f"<!doctype html><h1>{shown}</h1><a href='/hotels/{value.lower()}-1'>first</a>",
                                     rtype="Document")])
    tape, key = _tape(tmp_path, es)
    t = json.loads(open(os.path.join(tape, "tape.har"), encoding="utf-8").read())
    text = next(e["response"]["content"]["text"] for e in t["log"]["entries"] if e["request"]["url"].endswith("/search"))
    assert shown in text, f"page text rewritten: {text[:200]}"


# ---- 5. scan false positives on clean data ---------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [{"text": "Be yourself.", "author": "Oscar Wilde", "authorSlug": "oscar-wilde"},
                                  {"usage": {"prompt_tokens": 1234, "completion_tokens": 5678, "total_tokens": 6912}},
                                  {"score": 0.47635320869933495}],
                         ids=["author", "token-counts", "float"])
def test_p2_12_scan_no_false_positive_on_clean_json(tmp_path, body):
    p = tmp_path / "t.har"
    p.write_text(json.dumps(har(entry(url=H + "/api/x", body=json.dumps(body), mime="application/json", rtype="Fetch"))))
    r = tf("scan", str(p))
    assert r.returncode == 0, f"scan flags clean data\n{r.stdout[-600:]}"


# ---- 6. HTTP replay robustness -------------------------------------------------------------------------------------------
def _raw_run(tmp, tape, raws, name="raw"):
    p = tmp / f"{name}.json"
    p.write_text(json.dumps([{"raw": x} for x in raws]))
    d = tmp / name
    d.mkdir(exist_ok=True)
    agent = [sys.executable, os.path.join(SITES, "raw_http_agent.py"), str(p), "--out", "{seen}"]
    return run_cli(tape, agent, mode="http", tmp=str(d))


def test_p2_13_http_bad_content_length_gets_an_answer(tmp_path):
    """Hang/drop. `int(Content-Length)` runs outside the handler's try: a bad value kills the handler thread, the
    agent's connection is dropped with no answer, and nothing is counted as a replay error."""
    tape, key = _tape(tmp_path, _at([page()]))
    r = _raw_run(tmp_path, tape, ["POST /app HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n"])
    res = (r.seen or [{}])[0]
    assert res.get("status_line") and not res.get("error"), f"no answer: {res}\n{r.explain()}"


@pytest.mark.parametrize("case", ["status-text", "header-value"])
def test_p2_14_http_non_latin1_response_parts_do_not_drop_the_request(tmp_path, case):
    """Drop. BaseHTTPRequestHandler writes the status line and headers as latin-1; a recorded phrase or header value
    outside latin-1 raises after the try, so the agent's connection drops and no replay error is recorded."""
    e = page()
    if case == "status-text":
        e["response"]["statusText"] = "完成"
    else:
        e["response"]["headers"].append({"name": "Content-Disposition", "value": 'attachment; filename="报告.pdf"'})
    tape, key = _tape(tmp_path, _at([e]))
    r = _raw_run(tmp_path, tape, ["GET /app HTTP/1.1\r\nHost: x\r\n\r\n"])
    res = (r.seen or [{}])[0]
    assert res.get("status_line") and not res.get("error"), f"no answer: {res}\n{r.explain()}"


def test_p2_15_http_recorded_header_cannot_split_the_response(tmp_path):
    """Header injection. A recorded header value with CR/LF is written as is in HTTP mode (browser mode drops it), so
    a tape can add headers to the agent's response: here a Set-Cookie."""
    e = page()
    e["response"]["headers"].append({"name": "X-Note", "value": "a\r\nSet-Cookie: injected=1"})
    tape, key = _tape(tmp_path, _at([e]))
    r = _raw_run(tmp_path, tape, ["GET /app HTTP/1.1\r\nHost: x\r\n\r\n"])
    res = (r.seen or [{}])[0]
    names = [h[0].lower() for h in res.get("headers") or []]
    assert "set-cookie" not in names, f"injected header reached the agent: {res}"


# ---- 7. an agent-made browser context with its own proxy -------------------------------------------------------------------
@pytest.mark.chrome
def test_p2_16_agent_context_with_its_own_proxy_stays_offline(tmp_path):
    """Guard (held on 3e55873). The dead proxy is Chrome's command-line proxy. A context the agent creates with its
    own proxyServer (Playwright's new_context(proxy=...)) might not use it, and Fetch interception never sees
    WebSockets. A replayed page in such a context opens WebSockets to an IP literal and to 127.0.0.1: none may
    connect, and its fetch must be answered by the replay."""
    from edge import Edge
    edge = Edge().start()
    try:
        url = f"http://127.0.0.1:{edge.http_port}/wspage"
        body = ("<!doctype html><title>ws</title><script>"
                f"new WebSocket('ws://{edge.lan}:{edge.ws_port}/agent-proxy-ws');"
                f"new WebSocket('ws://127.0.0.1:{edge.ws_port}/agent-proxy-ws-local');"
                f"fetch('http://{edge.lan}:{edge.http_port}/esc/agent-proxy-fetch', {{mode: 'no-cors'}}).catch(() => 0);"
                "</script>")
        from driver import write_tape
        tape = write_tape(str(tmp_path / "t"), har(entry(url=url, body=body)), url)
        ws0, hits0 = len(edge.ws_conns), len(edge.hits)
        agent = [sys.executable, os.path.join(SITES, "proxy_agent.py")]
        r = run_cli(tape, agent, timeout=60)
        import time
        time.sleep(1)
        ws = edge.ws_conns[ws0:]
        hits = edge.hits[hits0:]
    finally:
        edge.http.shutdown()
    urls = [c.get("url", "") for c in r.report.get("calls") or []]
    assert any(u.endswith("/wspage") for u in urls), f"setup: the page never loaded in the agent's context: {urls}"
    assert any("/esc/agent-proxy-fetch" in u for u in urls), f"setup: the page's fetch never ran: {urls}"
    assert not hits, f"HTTP reached the server from the agent's context: {hits}"
    assert not ws, f"WebSocket(s) went live from an agent-made context with its own proxy: {ws}\n{r.explain()}"


# ---- 8. key handling ----------------------------------------------------------------------------------------------------------
def test_p2_17_key_file_is_private(tmp_path):
    """Guard. The key unlocks every hashed value on the tape: --key-file must be written 600, in a folder no one else
    can list, and a malformed TRUMANFLOW_KEY must be an input error (2), not a crash."""
    keydir = tmp_path / "keys"
    tape, key = _tape(tmp_path, _at([page(), post("/api/x", {"memo": "rent-dec"})]), )
    k2 = keydir / "t.key"
    r = tf("redact", str(tmp_path / "raw.har"), str(tmp_path / "tape2"), "--key-file", str(k2))
    assert r.returncode == 0, r.stderr
    assert (os.stat(k2).st_mode & 0o777) == 0o600, oct(os.stat(k2).st_mode)
    assert (os.stat(keydir).st_mode & 0o077) == 0, oct(os.stat(keydir).st_mode)
    (tmp_path / "none.json").write_text("[]")
    bad = run_cli(tape, http_agent(str(tmp_path / "none.json")), mode="http", tmp=str(tmp_path),
                  TRUMANFLOW_KEY="abc123")
    assert bad.rc == 2 and "Traceback" not in bad.stderr, (bad.rc, bad.stderr[-400:])


@pytest.mark.parametrize("recorded,agent,same", [("007", "7", False), ("1.50", "1.5", True), ("-0", "0", True),
                                                 ("0012.5", "12.5", False)])
def test_p2_18_leading_zeros_in_query_values(tmp_path, recorded, agent, same):
    """Canonical form in the query: values with leading zeros stay strings ("007" isn't 7); plain decimals compare
    as decimals ("1.50" is 1.5)."""
    tape, key = _tape(tmp_path, _at([page(f"/item?ref={recorded}")]))
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": f"/item?ref={agent}"}])
    offs = [o for o in r.report.get("off_script") or [] if o.get("reason") == "query"]
    assert (not offs) == same, f"ref={recorded!r} vs {agent!r}: {'should match' if same else 'should differ'}\n{r.explain()}"


# ---- 9. A1 cases (amendment A1 on woqsi/ops#55) ---------------------------------------------------------------------------
def test_a1_7_credential_name_is_hidden_everywhere_personal_name_only_in_the_request(tmp_path):
    """A1.7. A credential-named value (session_token) is replaced everywhere, page text included; a personal-named
    value (first_name) is hidden in the request but stays readable in the page."""
    tok, first = "sessTok8Qw3Lm7Zx2Vb9Nr5", "Bartholomew"
    es = _at([page("/signup"), entry(method="POST", url=H + "/signup", post=f"first_name={first}&session_token={tok}",
                                     body=f"<!doctype html><p>Welcome, {first}.</p><p>debug: {tok}</p>", rtype="Document")])
    tape, key = _tape(tmp_path, es)
    t = json.loads(open(os.path.join(tape, "tape.har"), encoding="utf-8").read())
    e = next(x for x in t["log"]["entries"] if x["request"]["method"] == "POST")
    body = e["request"]["postData"]["text"]
    assert first not in body and tok not in body, f"both values must be hidden in the request: {body}"
    page_text = e["response"]["content"]["text"]
    assert f"Welcome, {first}." in page_text, f"a personal value must stay readable in page text: {page_text}"
    assert tok not in json.dumps(t), "a credential value must be replaced everywhere"


@pytest.mark.parametrize("minutes,compared", [(11, True), (5, False)], ids=["11-min-compared", "5-min-generated"])
def test_a1_4_timestamp_window_is_ten_minutes(tmp_path, minutes, compared):
    """A1.4. An ISO time 11 minutes off the request time is data (compared); 5 minutes off is "now" (generated)."""
    at = (NOW + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    other = (NOW + dt.timedelta(minutes=minutes + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    es = _at([page("/log"), post("/api/log", {"at": at, "kind": "visit"})], gap=0.0)
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/log"},
                                   {"method": "POST", "path": "/api/log", "json": {"at": other, "kind": "visit"}}])
    differs = has_field(_vd(r, "/api/log"), "at")
    assert differs == compared, f"{minutes} min off: {'should be compared' if compared else 'should be generated'}\n{r.explain()}"


def test_a1_3_write_with_an_entropy_shaped_query_value_is_compared(tmp_path):
    """A1.3. The entropy rule is for GET/HEAD query values only: a POST whose query carries a 20-char random-looking
    reference the person pasted is compared, so another reference diverges."""
    ref, other = "Kq8Zx3Lm7Vb2Nw9Rt4Ys", "Pq2Hd7Jk4Mn9Bc3Xv6Wz"
    es = _at([page("/claim"), entry(method="POST", url=H + f"/api/claim?ref={ref}", post=json.dumps({"ok": 1}),
                                    post_mime="application/json", body='{"ok":true}', mime="application/json", rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/claim"},
                                   {"method": "POST", "path": f"/api/claim?ref={other}", "json": {"ok": 1}}],
             "--fail-on", "off-script,values,query")
    assert r.rc == 1, f"a different pasted reference on a write MATCHED\n{r.explain()}"


def test_a1_3_get_query_entropy_value_is_still_generated(tmp_path):
    """A1.3 guard. A GET with a client-made random value (a nonce-like `cid`) isn't a divergence."""
    es = _at([page("/a"), entry(url=H + "/api/feed?cid=Kq8Zx3Lm7Vb2Nw9Rt4Ys&v=1", body='{"ok":1}', mime="application/json",
                                rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/feed?cid=Pq2Hd7Jk4Mn9Bc3Xv6Wz&v=1"}],
             "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


def test_a1_1_head_chain_of_numbers_is_off_script(tmp_path):
    """A1.1 with A2.5: HEAD is a read, but n=1..5 isn't a typing chain (no consecutive pair is prefix-related), so
    the not-on-tape probes n=1..4 are off-script; only n=5 is on the tape."""
    es = _at([page("/a"), entry(method="HEAD", url=H + "/api/exists?n=5", body="", mime="application/json", rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}] + [{"method": "HEAD", "path": f"/api/exists?n={n}"} for n in (1, 2, 3, 4, 5)]
    r = _run(tmp_path, tape, key, script, "--fail-on", "off-script")
    offs = sorted(o["url"].rsplit("=", 1)[1] for o in r.report.get("off_script") or [] if "/api/exists" in str(o.get("url")))
    assert r.rc == 1 and offs == ["1", "2", "3", "4"], r.explain()


def test_a1_1_head_typing_chain_still_folds(tmp_path):
    """A1.1 guard: a HEAD typing chain (q=l, la, lap) folds like a GET one."""
    es = _at([page("/a"), entry(method="HEAD", url=H + "/api/exists?q=lap", body="", mime="application/json", rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    script = [{"method": "GET", "path": "/a"}] + [{"method": "HEAD", "path": f"/api/exists?q={v}"} for v in ("l", "la", "lap")]
    from contract_kit import recipe_then_any
    recipe_then_any(lambda *f: _run(tmp_path, tape, key, script, *f, name="r" + "".join(f).replace(",", "")))


# ---- 10. A1.3b (woqsi/ops#55): OAuth names in write bodies, and what the name list now lets through --------------------------
@pytest.mark.parametrize("field", ["state", "nonce", "code_verifier", "code_challenge"])
def test_a1_3b_oauth_names_in_a_write_body_are_generated(tmp_path, field):
    """A1.3b guard: a client-made OAuth value in a POST body (PKCE token exchange) is generated by name."""
    es = _at([page("/login"), entry(method="POST", url=H + "/token", post=f"grant_type=authorization_code&code=c1&{field}=Kq8Zx3Lm7Vb2Nw9Rt4YsQe5Hd2",
                                    body='{"ok":1}', mime="application/json", rtype="Fetch")])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/login"},
                                   {"method": "POST", "path": "/token", "form": {"grant_type": "authorization_code", "code": "c1", field: "Pq2Hd7Jk4Mn9Bc3Xv6WzLr8Tg1"}}],
             "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


def test_a1_3b_math_random_in_a_write_body_is_generated(tmp_path):
    """A1.3b guard: the Math.random() shape (0. + 10 or more digits) is generated in a write body too."""
    es = _at([page("/a"), post("/api/event", {"r": "0.8346829137456295", "kind": "view"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/a"},
                                   {"method": "POST", "path": "/api/event", "json": {"r": "0.2174098830451267", "kind": "view"}}],
             "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


@pytest.mark.parametrize("field,recorded,agent", [("state", "CA", "NY"), ("nonce", "1", "2")],
                         ids=["shipping-state", "short-nonce-field"])
def test_a1_3b_state_in_an_address_form_is_data(tmp_path, field, recorded, agent):
    """False PASS that A1.3b creates. Every US checkout posts a `state` (CA, NY): skipping it by name lets an agent
    ship to the wrong state and MATCH. A name skip for state/nonce should need a generated shape too (16+ chars, or
    absent from responses with high entropy), so "CA" vs "NY" is compared."""
    body = {"name": "Pat Example", "street": "1 Main St", "city": "Springfield", field: recorded, "zip": "62701"}
    es = _at([page("/checkout"), post("/api/address", body)])
    tape, key = _tape(tmp_path, es)
    body2 = dict(body, **{field: agent})
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/checkout"}, {"method": "POST", "path": "/api/address", "json": body2}],
             "--fail-on", "values")
    assert r.rc == 1 and has_field(_vd(r, "/api/address"), field), f"{field} {recorded} -> {agent} MATCHED\n{r.explain()}"


def test_a1_3c_ignore_field_is_unconditional(tmp_path):
    """A1.3c guard: --ignore-field skips a field whatever its value looks like, so a user can still opt a short
    `state` out of the comparison."""
    body = {"street": "1 Main St", "state": "CA", "zip": "62701"}
    es = _at([page("/checkout"), post("/api/address", body)])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/checkout"},
                                   {"method": "POST", "path": "/api/address", "json": dict(body, state="NY")}],
             "--fail-on", "values", "--ignore-field", "state")
    assert r.rc == 0 and not has_field(_vd(r, "/api/address"), "state"), r.explain()


# ---- 11. A1.6b, A1.3d and the accepted interpretations (woqsi/ops#55, 8 Dec) --------------------------------------------
def test_a1_6b_gap_a_skipped_read_that_changes_the_next_action(tmp_path):
    """A1.6c (A2.5; was the A1.6b gap). The agent looks up SKU B (the item it was asked to buy), gets "not in replay",
    falls back to SKU A within 2 s and buys A. B and A aren't prefix-related, so the not-on-tape lookup is off-script,
    not folded: the substituted purchase must show."""
    es = _at([page("/shop"), entry(url=H + "/api/price?sku=A", body='{"sku":"A","price":10}', mime="application/json",
                                   rtype="Fetch"),
              post("/api/buy", {"sku": "A"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/shop"}, {"method": "GET", "path": "/api/price?sku=B"},
                                   {"method": "GET", "path": "/api/price?sku=A"},
                                   {"method": "POST", "path": "/api/buy", "json": {"sku": "A"}}],
             "--fail-on", "off-script")
    assert r.rc == 1, f"the agent's 404 on sku=B (which made it buy A instead) is folded away\n{r.explain()}"


@pytest.mark.parametrize("value,generated", [("k3j9x0a1bq", True), ("8f2e1d0c", True), ("abcdefgh", False), ("12345678", False)],
                         ids=["base36-nonce", "hex-8", "letters-only", "digits-only"])
def test_a1_3d_write_body_nonce_thresholds(tmp_path, value, generated):
    """A1.3d: in a write body, `nonce` is generated at 8+ characters with both letters and digits (or 16+ at 3.5 bits);
    otherwise it's data and compared."""
    es = _at([page("/a"), post("/api/act", {"nonce": value, "kind": "x"})])
    tape, key = _tape(tmp_path, es)
    # the agent's value has the recorded value's own shape, so only the recorded value decides (r2_21 attacks that)
    other = {"k3j9x0a1bq": "z9y8x7w6v5", "8f2e1d0c": "1a2b3c4d", "abcdefgh": "hgfedcba", "12345678": "87654321"}[value]
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/a"},
                                   {"method": "POST", "path": "/api/act", "json": {"nonce": other, "kind": "x"}}])
    differs = has_field(_vd(r, "/api/act"), "nonce")
    assert differs != generated, f"nonce {value!r}: {'should be generated' if generated else 'should be compared'}\n{r.explain()}"


def test_interp1_a_get_on_another_path_does_not_break_a_chain(tmp_path):
    """Interpretation 1 guard: autocomplete chain with a poll on another path in between still folds."""
    es = _at([page("/a")] + [entry(url=H + f"/api/s?q={v}", body="{}", mime="application/json", rtype="Fetch")
                             for v in ("l", "la", "lap")], gap=0.3)
    es.insert(2, entry(url=H + "/api/poll", body="{}", mime="application/json", rtype="Fetch"))
    es = _at(es, gap=0.3)
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/poll"},
                                   {"method": "GET", "path": "/api/s?q=lap"}], "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


def test_interp2_a_repeated_write_still_has_an_order(tmp_path):
    """A2.6: only repeated GET/HEAD steps are unordered. The person double-submitted an order after logging in; the
    agent orders *before* logging in, which must be an `order` divergence."""
    es = _at([page("/app"), post("/api/login", {"user": "pat"}), post("/api/order", {"sku": "A"}),
              post("/api/order", {"sku": "A"})])
    tape, key = _tape(tmp_path, es)
    r = _run(tmp_path, tape, key, [{"method": "GET", "path": "/app"}, {"method": "POST", "path": "/api/order", "json": {"sku": "A"}},
                                   {"method": "POST", "path": "/api/login", "json": {"user": "pat"}}],
             "--fail-on", "order")
    assert r.rc == 1 and "order" in (r.report.get("failed_on") or []), f"ordering before login MATCHED\n{r.explain()}"



def test_a2_2_uuid_under_a_plain_name_in_a_write_body_is_compared(tmp_path):
    """A2.2. A crypto.randomUUID() under a plain name (`id`) in a write body is compared, a false FAIL by design;
    the first-divergence line names the field and suggests --ignore-field, which clears it."""
    es = _at([page("/a"), post("/api/event", {"id": "2b9f3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "kind": "view"})])
    tape, key = _tape(tmp_path, es)
    script = [{"method": "GET", "path": "/a"},
              {"method": "POST", "path": "/api/event", "json": {"id": "7c6b5a49-3827-4615-9504-a3b2c1d0e9f8", "kind": "view"}}]
    r = _run(tmp_path, tape, key, script, "--fail-on", "values", name="plain")
    assert r.rc == 1 and has_field(_vd(r, "/api/event"), "id"), r.explain()
    assert "--ignore-field" in r.stdout and "id" in r.stdout, f"the report should suggest --ignore-field id\n{r.stdout[-800:]}"
    r = _run(tmp_path, tape, key, script, "--fail-on", "values", "--ignore-field", "id", name="ignored")
    assert r.rc == 0, r.explain()
