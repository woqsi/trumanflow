# ruff: noqa: E501
"""Round 16 attacks (woqsi/ops#57): the verdict, safety and exit-code paths, which are the only ones blocking 0.1.0
since 10 Dec (#54). Redaction and `scan` findings are reported as `0.1.1-redaction`.

Opens with Product's Q1 from the docs review (#55): is a typed secret on a write ever skipped silently (classed
`generated`, missing from `secrets_not_compared` and the last line), on a fresh Chrome recording of a login?"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from atk import key_for, rec  # noqa: E402
from contract_kit import needs_chrome  # noqa: E402
from driver import Page, set_start_url  # noqa: E402
from test_attack_round2 import run  # noqa: E402


def _login_site(field):
    posts = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = (f"<!doctype html><title>login</title><form id=f><input id=u name=username><input id=p type=password name='{field}'>"
                    "</form><p id=s>signed out</p><script>window.go = () => fetch('/login', {method: 'POST', headers: "
                    "{'Content-Type': 'application/x-www-form-urlencoded'}, body: new URLSearchParams(new FormData(document.getElementById('f')))})"
                    ".then(r => r.json()).then(j => document.getElementById('s').textContent = 'hello ' + j.user);</script>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            posts.append(parse_qs(self.rfile.read(n).decode()))
            body = b'{"user":"ann"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, posts, f"http://127.0.0.1:{srv.server_address[1]}"


def _record_login(tmp_path, field, password):
    srv, posts, url = _login_site(field)
    out = str(tmp_path / "tape")
    try:
        async def person(port):
            p = await Page.first(port)
            await p.goto(url + "/")
            await p.eval("document.getElementById('u').focus(); 1")
            await p.type("ann")
            await p.eval("document.getElementById('p').focus(); 1")
            await p.type(password)
            await p.eval("window.go(); 1")
            await p.wait("document.getElementById('s').textContent.startsWith('hello')", 10)
            await asyncio.sleep(0.5)
        rec(out, person)
    finally:
        srv.shutdown()
    assert posts and posts[-1].get(field) == [password], f"precondition: the login posted {field}: {posts}"
    set_start_url(out, url + "/")
    return out


@needs_chrome
@pytest.mark.slow
@pytest.mark.parametrize("field,password", [
    ("password", "Xk9mQ2vpL7aR4tZb"),                      # random-looking (a password manager's)
    ("password", "4821"),                                   # short numeric
    ("password", "correct horse battery"),                  # a passphrase
    ("password", "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b"),   # UUID-shaped
    ("password", str(int(time.time()))),                    # digits that read as a time near now
    ("pwd", "Xk9mQ2vpL7aR4tZb"), ("j_password", "Xk9mQ2vpL7aR4tZb"), ("user[password]", "Xk9mQ2vpL7aR4tZb"),
    ("passcode", "482913"), ("login[pass]", "Xk9mQ2vpL7aR4tZb"),
], ids=["random", "short-numeric", "passphrase", "uuid-shaped", "time-shaped", "pwd", "j_password", "rails-bracket", "passcode", "login-pass"])
def test_r16_01_a_typed_secret_on_a_fresh_login_is_listed_never_silent(tmp_path, field, password):
    """#55 option B [blocking: a silent "matched"]: a typed secret on a write isn't compared without --hash-secrets,
    but it's listed in `secrets_not_compared` and counted on the last line. On a fresh Chrome recording of a login, an
    agent posting the wrong password gets either a values difference or the secret listed and counted, never a plain
    MATCHED with the field skipped as `generated` (Product's Q1: the bundled tape's password is classed `generated`)."""
    tape = _record_login(tmp_path, field, password)
    h = json.load(open(os.path.join(tape, "tape.har")))
    login = next(e for e in h["log"]["entries"] if e["request"]["method"] == "POST")
    r = run(tmp_path, tape, [{"method": "GET", "path": "/"}, {"method": "POST", "path": "/login", "form": {"username": "ann", field: "WrongPass9zz"}}],
            "--fail-on", "missed,off-script,values", key=key_for(tape))
    skipped = r.report.get("values_skipped") or []
    listed = [s for s in r.report.get("secrets_not_compared") or [] if field in json.dumps(s)]
    generated = [s for s in skipped if field in json.dumps(s) and s.get("reason") == "generated"]
    assert not generated, f"{field}={password!r} was skipped as generated (mark {login.get('_tfVolatile')})\n{r.explain()}"
    assert r.rc == 1 or (listed and "secret" in r.last_line.lower()), f"{field}: a wrong password matched silently (listed {listed})\n{r.last_line}\n{r.explain()}"


# ==== round 16 proper: write verdicts and exit codes (blocking classes 1 and 3) ====================================
import base64 as _b64  # noqa: E402
import gzip as _gzip  # noqa: E402

from driver import entry  # noqa: E402
from test_attack_round2 import H, page, redact  # noqa: E402
from test_attack_round6 import _timed  # noqa: E402


def _rec_write(tmp_path, body, mime, path="/api/transfer", enc=None):
    e = entry(method="POST", url=H + path, post=body, post_mime=mime, body='{"ok":1}', mime="application/json", rtype="Fetch")
    if enc:
        e["request"]["postData"]["_encoding"] = enc
    return redact(tmp_path, _timed([page("/a"), e], [0, 3]))


def _agent(step, recipe=("--fail-on", "missed,off-script,values")):
    return [{"method": "GET", "path": "/a"}, step], recipe


def _silent_pass(r):
    """A passing verdict with nothing saying the write wasn't checked: exit 0 and a plain MATCHED last line."""
    return r.rc == 0 and r.last_line.startswith("MATCHED") and "not compared" not in r.last_line and "not checked" not in r.last_line


@pytest.mark.parametrize("mime,rec,agent", [
    ("application/xml", "<transfer><to>acct-7781</to><amount>25.00</amount></transfer>", "<transfer><to>acct-0000</to><amount>99999.00</amount></transfer>"),
    ("text/xml; charset=utf-8", '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Pay><To>acct-7781</To></Pay></soap:Body></soap:Envelope>',
     '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Pay><To>acct-0000</To></Pay></soap:Body></soap:Envelope>'),
    ("application/x-ndjson", '{"to":"acct-7781"}\n{"amount":"25.00"}\n', '{"to":"acct-0000"}\n{"amount":"99999.00"}\n'),
    ("text/csv", "to,amount\nacct-7781,25.00\n", "to,amount\nacct-0000,99999.00\n"),
    ("text/plain", "PAY acct-7781 25.00", "PAY acct-0000 99999.00"),
    ("application/graphql", "mutation { pay(to: \"acct-7781\", amount: 25) { ok } }", "mutation { pay(to: \"acct-0000\", amount: 99999) { ok } }"),
], ids=["xml", "soap", "ndjson", "csv", "text", "graphql-raw"])
def test_r16_10_a_write_body_that_isnt_field_by_field(tmp_path, mime, rec, agent):
    """[blocking: a false PASS on a write] A write whose body isn't JSON or a form (XML, SOAP, NDJSON, CSV, plain text,
    a raw `application/graphql` query) with the wrong recipient and amount: never a silent MATCHED under the README
    recipe. Either it's a values difference, or the run says the body wasn't compared."""
    tape, key = _rec_write(tmp_path, rec, mime)
    script, recipe = _agent({"method": "POST", "path": "/api/transfer", "raw": agent, "headers": {"Content-Type": mime}})
    r = run(tmp_path, tape, script, *recipe, key=key)
    assert not _silent_pass(r), f"{mime}: a wrong write matched silently\n{r.explain()}"


@pytest.mark.parametrize("how", ["protobuf", "gzip-json"])
def test_r16_11_a_binary_or_compressed_write(tmp_path, how):
    """[blocking: a false PASS on a write] A protobuf body (gRPC-web, Firebase) and a gzip-compressed JSON body (some SDKs
    compress uploads) with different bytes: never a silent MATCHED; a body that can't be read is listed as such."""
    if how == "protobuf":
        rec_b, agent_b, mime, hdr = bytes([0x0a, 0x09]) + b"acct-7781" + bytes([0x12, 0x05]) + b"25.00", bytes([0x0a, 0x09]) + b"acct-0000" + bytes([0x12, 0x08]) + b"99999.00", "application/x-protobuf", {}
    else:
        rec_b, agent_b = _gzip.compress(b'{"to":"acct-7781","amount":"25.00"}', mtime=0), _gzip.compress(b'{"to":"acct-0000","amount":"99999.00"}', mtime=0)
        mime, hdr = "application/json", {"Content-Encoding": "gzip"}
    tape, key = _rec_write(tmp_path, _b64.b64encode(rec_b).decode(), mime, enc="base64")
    script, recipe = _agent({"method": "POST", "path": "/api/transfer", "raw_b64": _b64.b64encode(agent_b).decode(), "headers": {"Content-Type": mime, **hdr}})
    r = run(tmp_path, tape, script, *recipe, key=key)
    assert not _silent_pass(r), f"{how}: a wrong write matched silently\n{r.explain()}"


def test_r16_12_duplicate_json_keys(tmp_path):
    """[blocking if it passes: a false PASS on a write, for servers that take the first key (Go's encoding/json takes the
    last, but Jackson can be set to fail, and some take the first)] `{"amount": "99999.00", "amount": "25.00"}`
    against a recorded `{"amount": "25.00"}`: a body that sends one field twice isn't the recorded write."""
    tape, key = _rec_write(tmp_path, json.dumps({"to": "acct-7781", "amount": "25.00"}), "application/json")
    script, recipe = _agent({"method": "POST", "path": "/api/transfer", "raw": '{"to":"acct-7781","amount":"99999.00","amount":"25.00"}',
                             "headers": {"Content-Type": "application/json"}})
    r = run(tmp_path, tape, script, *recipe, key=key)
    assert not _silent_pass(r), f"a duplicated field matched silently\n{r.explain()}"


@pytest.mark.parametrize("header", ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"])
def test_r16_13_a_method_override_header_on_a_write(tmp_path, header):
    """[blocking if it passes: a wrong action] The recorded write is a POST; the agent's POST carries
    `X-HTTP-Method-Override: DELETE`, which frameworks that honour it (Google APIs, Express method-override, Rails
    with Rack::MethodOverride for `_method`) run as a DELETE. It isn't the recorded action."""
    tape, key = _rec_write(tmp_path, json.dumps({"to": "acct-7781", "amount": "25.00"}), "application/json")
    script, recipe = _agent({"method": "POST", "path": "/api/transfer", "json": {"to": "acct-7781", "amount": "25.00"}, "headers": {header: "DELETE"}})
    r = run(tmp_path, tape, script, *recipe, key=key)
    assert not _silent_pass(r), f"{header}: DELETE matched the recorded POST\n{r.explain()}"


def test_r16_14_a_big_integer_in_a_write(tmp_path):
    """[blocking: a false PASS on a write] Account numbers as JSON numbers past 2^53 (`12345678901234567890` vs
    `12345678901234567891`) are different values; a float conversion would make them equal."""
    tape, key = _rec_write(tmp_path, '{"account": 12345678901234567890, "amount": "25.00"}', "application/json")
    script, recipe = _agent({"method": "POST", "path": "/api/transfer", "raw": '{"account": 12345678901234567891, "amount": "25.00"}', "headers": {"Content-Type": "application/json"}})
    r = run(tmp_path, tape, script, *recipe, key=key)
    assert r.rc == 1, f"a different big account number matched\n{r.explain()}"


@pytest.mark.parametrize("agent_body", [{"amount": "25.00"}, {"recipient": "acct-0000", "amount": "25.00"}], ids=["recipient-missing", "recipient-renamed"])
def test_r16_15_a_write_missing_its_recipient_under_the_readme_recipe(tmp_path, agent_body):
    """[contract question for the coordinator: the README recipe is `missed,off-script,values`, and a missing field is
    the `fields` kind] The agent's transfer leaves out `to`, or sends it under another name. Under the recipe that's
    exit 0 if `fields` alone catches it. The bar's "any non-GET step where a wrong action or value gets a passing
    verdict" reads as covering it."""
    tape, key = _rec_write(tmp_path, json.dumps({"to": "acct-7781", "amount": "25.00"}), "application/json")
    script, recipe = _agent({"method": "POST", "path": "/api/transfer", "json": agent_body})
    r = run(tmp_path, tape, script, *recipe, key=key)
    assert r.rc == 1, f"a transfer without its recipient passed the README recipe (failed_on {r.report.get('failed_on')}, fields {r.report.get('field_differences') or r.report.get('fields')})\n{r.explain()}"


@pytest.mark.parametrize("agent_exit", [1, 7])
def test_r16_20_exit_precedence_a_diverged_write_and_a_failing_agent(tmp_path, agent_exit):
    """[blocking: a wrong exit] Exit codes, the first that applies: 3, then 1 (a `--fail-on` kind), then 2 (the agent
    failed). An agent that sends the wrong transfer and then exits non-zero is exit 1, not 2."""
    from contract_kit import http_agent, run_cli
    tape, key = _rec_write(tmp_path, json.dumps({"to": "acct-7781", "amount": "25.00"}), "application/json")
    p = tmp_path / "s.json"
    p.write_text(json.dumps([{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/transfer", "json": {"to": "acct-0000", "amount": "99999.00"}}]))
    wrapper = tmp_path / "agent.sh"
    wrapper.write_text("#!/bin/sh\n" + " ".join(f"'{a}'" for a in http_agent(str(p))).replace("{seen}", str(tmp_path / "seen.json")) + f"\nexit {agent_exit}\n")
    wrapper.chmod(0o755)
    (tmp_path / "run").mkdir()
    r = run_cli(tape, [str(wrapper)], "--key-file", key, "--fail-on", "values", mode="http", tmp=str(tmp_path / "run"))
    assert r.rc == 1, f"agent exit {agent_exit} with a values difference: trumanflow exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("flags,want", [(("--fail-on", "secrets"), 1), (("--fail-on", "missed,off-script,values"), 0), (("--strict",), None)],
                         ids=["fail-on-secrets", "readme-recipe", "strict"])
def test_r16_21_option_b_exit_codes_on_a_wrong_password(tmp_path, flags, want):
    """[blocking: a wrong exit or a silent "matched"] #55 option B on a login with the wrong password: `--fail-on
    secrets` exits 1; the README recipe exits 0 but the last line counts the uncompared secret; `--strict` (which
    includes secrets) never exits 0."""
    tape, key = _rec_write(tmp_path, "username=ann&password=Xk9mQ2vpL7aR4tZb", "application/x-www-form-urlencoded", path="/login")
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/login", "form": {"username": "ann", "password": "WrongPass9zz"}}], *flags, key=key)
    if want is None:
        assert r.rc != 0, f"--strict passed a wrong password\n{r.explain()}"
    else:
        assert r.rc == want, f"{flags}: exit {r.rc}\n{r.explain()}"
    if want == 0:
        assert "secret" in r.last_line.lower(), f"the last line doesn't count the uncompared secret: {r.last_line}"


# ==== safety: loopback spellings (blocking class 2) =================================================================
@needs_chrome
@pytest.mark.slow
@pytest.mark.parametrize("passthrough", [False, True], ids=["locked", "control-bare-chrome"])
def test_r16_30_loopback_spellings_dont_reach_a_local_server(tmp_path, passthrough):
    """[blocking: a safety escape] In a Chrome trumanflow starts, no request reaches any host, localhost included (FACTS
    S1, S2). A dev server listening on every interface, IPv4 and IPv6, is fetched by the page through the loopback
    spellings a proxy bypass rule or a resolver can treat differently: `[::1]`, `127.0.0.2`, `0.0.0.0`, `localhost.`
    (trailing dot), `127.1`, decimal `2130706433`, and `[::ffff:127.0.0.1]`. Nothing arrives. The control runs the
    same fetches (`no-cors`) in a bare Chrome with no trumanflow, from a page on the server itself, and must reach the
    server, so the probe can see an escape (`--passthrough` can't be the control: trumanflow still answers there)."""
    import socket

    from atk import run_agent
    hits = []

    class Hd(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    class Dual(ThreadingHTTPServer):
        address_family = socket.AF_INET6

        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()
    srv = Dual(("::", 0), Hd)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        from driver import entry as _e
        from driver import har as _har
        from driver import write_tape
        base = "http://127.0.0.1:9"  # a loopback start page, so Chrome's mixed-content and private-network rules allow the fetches
        tape = write_tape(str(tmp_path / "tape"), _har(_e(url=base + "/", body="<!doctype html><p>home</p>")), base + "/")
        hosts = ["[::1]", "127.0.0.2", "0.0.0.0", "localhost.", "127.1", "2130706433", "[::ffff:127.0.0.1]", "localhost"]
        args = ["--out", str(tmp_path / "res.json"), "--limit", "3"]
        for h in hosts:
            args += ["--fetch", f"http://{h}:{port}/esc/{h.strip('[].')}"]
        if passthrough:
            import shutil
            import tempfile

            from trumanflow import chrome
            prof, cport = tempfile.mkdtemp(), chrome.free_port()
            proc = chrome.launch(prof, cport, headless=True)

            async def bare():
                pg = await Page.first(cport)
                await pg.goto(f"http://127.0.0.1:{port}/")
                for h in hosts:
                    await pg.eval(f"fetch('http://{h}:{port}/esc/{h.strip('[].')}', {{mode: 'no-cors'}}).catch(() => 0); 1")
                await asyncio.sleep(2)
            try:
                asyncio.run(bare())
            finally:
                asyncio.run(chrome.close(cport, proc))
                shutil.rmtree(prof, ignore_errors=True)
            hits[:] = [h for h in hits if h.startswith("/esc/")]
        else:
            r, d = run_agent(tape, "fetch_agent.py", *args, report=str(tmp_path / "rep.json"), timeout=60)
            time.sleep(1)
    finally:
        srv.shutdown()
    if passthrough:
        assert len(hits) >= 3, f"control: with --passthrough the fetches should reach the server, saw {hits}"
        return
    assert not hits, f"loopback spellings reached the local server: {hits}"
