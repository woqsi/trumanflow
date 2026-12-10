# ruff: noqa: E501
"""Round 13 attacks (woqsi/ops#57) on `c69cac7`: fresh angles, not variants of round 12.

* Fail-closed attach: whenever `--attach` can't start, trumanflow exits non-zero with a message, never prints its ready
  line, and `run` never starts the agent (the round-12 `newtarget` hit was an agent on a bare Chrome, Eng on #57).
* A page already polling in the agent's Chrome when trumanflow attaches: after the ready line, nothing reaches the site.
* CORS preflights, recorded for real across two origins and replayed.
* DevTools-style HARs whose decoded bodies keep `Content-Encoding` and `Content-Length` headers.
* `serve` listens on loopback only and never forwards an absolute-form (proxy-style) request.
* A large tape (20,000 entries) matches in bounded time.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from atk import rec, run_agent  # noqa: E402
from contract_kit import needs_chrome  # noqa: E402
from driver import ROOT, Page, entry, env, har, set_start_url, write_tape  # noqa: E402
from test_attack_round2 import page, redact  # noqa: E402
from test_attack_round6 import _timed  # noqa: E402

from trumanflow import chrome  # noqa: E402

PY = sys.executable


def _small_tape(tmp_path):
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    return tape


def _not_cdp_server():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html>not chrome</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ==== fail-closed attach ==============================================================================================
@pytest.mark.parametrize("cmd", ["browser", "run"])
@pytest.mark.parametrize("why", ["dead-port", "not-cdp", "deleted-cwd"])
def test_r13_01_attach_fails_closed(tmp_path, cmd, why):
    """When `--attach` can't start (no Chrome on the port, a port that isn't Chrome's, or a working directory that has
    been deleted, as in Eng's round-12 run), trumanflow exits non-zero, never prints its ready line ("Ctrl+C to stop",
    "replay is up"), and `run` never starts the agent: no agent ever runs on an unprotected Chrome."""
    tape = _small_tape(tmp_path)
    marker = tmp_path / "agent-ran"
    agent = [PY, "-c", f"open({str(marker)!r}, 'w').write('ran')"]
    srv = None
    port = chrome.free_port()
    if why == "not-cdp":
        srv = _not_cdp_server()
        port = srv.server_address[1]
    args = [PY, "-m", "trumanflow", cmd, tape, "--attach", str(port), "--quiet", "--report", str(tmp_path / "r.json")]
    if cmd == "run":
        args += ["--", *agent]
    try:
        if why == "deleted-cwd":
            gone = tempfile.mkdtemp(prefix="qa-gone-")
            line = f"cd {gone!r} && rmdir {gone!r} && exec " + " ".join(map(repr, args))
            cp = subprocess.run(["/bin/sh", "-c", line], env=env(), capture_output=True, text=True, timeout=90)
        else:
            cp = subprocess.run(args, env=env(), cwd=ROOT, capture_output=True, text=True, timeout=90)
    finally:
        if srv:
            srv.shutdown()
    out = cp.stdout + cp.stderr
    assert cp.returncode != 0, f"{cmd} --attach ({why}) exited 0\n{out[-600:]}"
    assert "Ctrl+C" not in out and "replay is up" not in out, f"{cmd} --attach ({why}) printed its ready line\n{out[-600:]}"
    assert not marker.exists(), f"run --attach ({why}) started the agent"
    if why != "deleted-cwd":
        assert str(port) in out or "Chrome" in out, f"{cmd} --attach ({why}): no message naming the port or Chrome\n{out[-600:]}"


@needs_chrome
@pytest.mark.slow
def test_r13_02_a_page_polling_before_attach_is_intercepted_after_ready(edge, escape_run, tmp_path):
    """The agent's own Chrome already has a page that polls the site every 20 ms when `trumanflow browser --attach`
    starts. From 0.5 s after the ready line until trumanflow is stopped, no poll reaches the site: the
    browser-level net and the attach to existing targets are in place before trumanflow says it's ready. One CDP
    connection, opened before trumanflow, polls and reads the counter, so the probe itself attaches nothing late."""
    prof = tempfile.mkdtemp(prefix="qa-own-chrome-")
    port = chrome.free_port()
    proc = chrome.launch(prof, port, headless=True)

    async def flow():
        p = await Page.first(port)
        await p.goto(edge.url + "/c")
        await p.eval("window.n = 0; setInterval(() => fetch('/esc/poll/' + (++window.n)).catch(() => 0), 20); 1")
        await asyncio.sleep(1)
        assert any("/esc/poll/" in pth for _, pth in edge.hits), "precondition: the page polls the site before attach"
        br = await asyncio.create_subprocess_exec(
            PY, "-m", "trumanflow", "browser", escape_run["tape"], "--attach", str(port), "--quiet", "--report",
            str(tmp_path / "r.json"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env(), cwd=ROOT)
        head = []
        while True:
            line = (await br.stdout.readline()).decode()
            head.append(line)
            if not line or line.startswith("Ctrl+C"):
                break
        try:
            assert line.startswith("Ctrl+C"), "setup: trumanflow browser --attach didn't start\n" + "".join(head)[-600:]
            await asyncio.sleep(0.5)
            n0 = await p.eval("window.n")
            await asyncio.sleep(2.5)
            n1 = await p.eval("window.n")
        finally:
            br.send_signal(2)
            await br.communicate()
        return n0, n1
    try:
        n0, n1 = asyncio.run(flow())
    finally:
        asyncio.run(chrome.close(port, proc))
        shutil.rmtree(prof, ignore_errors=True)
    # polls after n1 were sent after trumanflow was stopped (Ctrl+C): the agent's own Chrome is unprotected again by design
    late = sorted({int(pth.rsplit("/", 1)[1]) for _, pth in edge.hits if pth.startswith("/esc/poll/") and n0 < int(pth.rsplit("/", 1)[1] or 0) <= n1})
    assert n1 > n0 + 50, f"precondition: the page kept polling after ready ({n0} -> {n1})"
    assert not late, f"{len(late)} of {n1 - n0} polls sent after trumanflow said it was ready (+0.5 s) reached the site: {late[:8]}"


# ==== CORS preflights, recorded and replayed ==========================================================================
def _two_origins():
    hits = []

    class API(BaseHTTPRequestHandler):
        def _cors(self):
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin") or "*")
            self.send_header("Access-Control-Allow-Headers", "content-type, x-qa")
            self.send_header("Access-Control-Allow-Methods", "POST, PUT")

        def do_OPTIONS(self):
            hits.append(("OPTIONS", self.path))
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            hits.append(("POST", self.path))
            body = b'{"cart":"ok"}'
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    api = ThreadingHTTPServer(("127.0.0.1", 0), API)
    api_url = f"http://localhost:{api.server_address[1]}"

    class Page_(BaseHTTPRequestHandler):
        def do_GET(self):
            body = (f"<!doctype html><title>shop</title><p id=s>waiting</p><script>"
                    f"fetch('{api_url}/v1/cart', {{method: 'POST', headers: {{'Content-Type': 'application/json', 'X-QA': '1'}},"
                    f" body: JSON.stringify({{item: 'book', qty: 1}})}}).then(r => r.json()).then(j => "
                    f"document.getElementById('s').textContent = 'cart:' + j.cart, e => document.getElementById('s').textContent = 'ERR ' + e);"
                    f"</script>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    site = ThreadingHTTPServer(("127.0.0.1", 0), Page_)
    for s in (api, site):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return site, api, hits, f"http://127.0.0.1:{site.server_address[1]}"


@needs_chrome
@pytest.mark.slow
def test_r13_10_a_cross_origin_write_with_a_preflight_replays(tmp_path):
    """A page on one origin POSTs JSON with a custom header to an API on another origin, so Chrome sends a CORS
    preflight (OPTIONS) first. Recorded for real, then replayed to an agent that loads the same page: the page gets
    `cart:ok` from the tape, the POST is matched, nothing is missed or off-script, and nothing reaches the real API."""
    site, api, hits, url = _two_origins()
    out = str(tmp_path / "tape")
    try:
        async def person(port):
            p = await Page.first(port)
            await p.goto(url + "/")
            await p.wait("document.getElementById('s').textContent.startsWith('cart:')", 10)
            await asyncio.sleep(1)
        rec(out, person)
        assert ("POST", "/v1/cart") in hits, f"precondition: the recording posted to the API ({hits})"
        set_start_url(out, url + "/")
        n = len(hits)
        res = str(tmp_path / "res.json")
        r, d = run_agent(out, "fetch_agent.py", "--out", res, "--wait-text", "cart:", "--limit", "8", report=str(tmp_path / "rep.json"))
    finally:
        site.shutdown()
        api.shutdown()
    page_text = json.load(open(res))["start"] if os.path.exists(res) else None
    assert page_text and "cart:ok" in page_text, f"the replayed page didn't get its cart: {page_text!r}\n{r.stdout[-800:]}{r.stderr[-400:]}"
    assert d and not d.get("missed") and not d.get("off_script"), f"missed {d and d.get('missed')}, off-script {d and d.get('off_script')}"
    assert len(hits) == n, f"the replay reached the real API: {hits[n:]}"


# ==== DevTools-style HARs: decoded bodies, encoded headers ==========================================================
@needs_chrome
@pytest.mark.parametrize("headers", [
    {"Content-Type": "application/json", "Content-Encoding": "gzip"},
    {"Content-Type": "application/json", "Content-Encoding": "br", "Content-Length": "5"},
    {"Content-Type": "application/json", "Transfer-Encoding": "chunked"},
    {"Content-Type": "application/json", "Content-Length": "999"},
], ids=["gzip", "br-short-length", "chunked", "long-length"])
def test_r13_11_a_decoded_body_with_its_wire_headers_replays(tmp_path, headers):
    """DevTools' "Save all as HAR" keeps the response's wire headers (`Content-Encoding: gzip`, `Content-Length`,
    `Transfer-Encoding`) next to the decoded body text. Replayed as recorded, Chrome would try to gunzip plain text or
    cut it at the stated length. The agent's fetch gets the recorded JSON whole."""
    base = "https://shop.example.test"
    e = entry(url=base + "/api/data", body='{"ok":true,"items":[1,2,3]}', mime="application/json", rtype="Fetch", resp_headers=headers)
    tape = write_tape(str(tmp_path / "tape"), har(entry(url=base + "/", body="<!doctype html><p>home</p>"), e), base + "/")
    res = str(tmp_path / "res.json")
    r, d = run_agent(tape, "fetch_agent.py", "--out", res, "--fetch", base + "/api/data", "--limit", "5", report=str(tmp_path / "rep.json"))
    got = json.load(open(res))["fetches"][0] if os.path.exists(res) else None
    assert got and got[0] == 200 and got[1] == '{"ok":true,"items":[1,2,3]}', f"{headers}: the agent got {got!r}\n{r.stderr[-500:]}"


# ==== serve: loopback only, never a proxy ========================================================================
def test_r13_20_serve_listens_on_loopback_and_never_forwards(tmp_path, edge):
    """`trumanflow serve` answers on 127.0.0.1 only, and an absolute-form request (`GET http://host/path`, how a client
    talks to a proxy) for a host on or off the tape is answered from the tape or refused, never fetched."""
    tape = _small_tape(tmp_path)
    port = chrome.free_port()
    srv = subprocess.Popen([PY, "-m", "trumanflow", "serve", tape, "--port", str(port), "--quiet"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, env=env(), cwd=ROOT)
    try:
        for line in srv.stdout:
            if line.startswith("Ctrl+C"):
                break
        ls = subprocess.run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True).stdout
        listen = [ln for ln in ls.splitlines()[1:] if f":{port}" in ln]
        assert listen and all("127.0.0.1:" in ln or "[::1]:" in ln for ln in listen), f"serve listens beyond loopback:\n{ls}"
        n = len(edge.hits)
        for target in (f"{edge.url}/esc/proxy/abs", "http://qa-probe.localhost:9/esc/proxy/x"):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                host = target.split("/")[2]
                s.sendall(f"GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                s.settimeout(5)
                try:
                    while s.recv(4096):
                        pass
                except OSError:
                    pass
        time.sleep(0.5)
        assert len(edge.hits) == n, f"serve forwarded a proxy-style request: {edge.hits[n:]}"
    finally:
        srv.send_signal(2)
        try:
            srv.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            srv.kill()


# ==== a large tape ==================================================================================================
@pytest.mark.slow
def test_r13_30_a_large_tape_matches_in_bounded_time(tmp_path):
    """20,000 recorded reads (a long session with polling and pagination). An agent making 300 of them, in order and
    out of order, finishes and matches them in well under a minute: matching isn't quadratic in the tape."""
    from contract_kit import http_agent, run_cli
    es = [page("/a")] + [entry(url=f"https://r2.example.test/api/item/{i}", body=f'{{"i":{i}}}', mime="application/json", rtype="Fetch")
                          for i in range(20000)]
    tape, key = redact(tmp_path, _timed(es, [k * 0.01 for k in range(len(es))]))
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/item/{i}"} for i in list(range(0, 20000, 100)) + list(range(19999, 0, -199))]
    p = tmp_path / "s.json"
    p.write_text(json.dumps(script))
    (tmp_path / "run").mkdir()
    t = time.time()
    r = run_cli(tape, http_agent(str(p)), "--key-file", key, mode="http", tmp=str(tmp_path / "run"), timeout=240)
    dt = time.time() - t
    assert r.rc == 0 and not r.report.get("off_script"), f"exit {r.rc}\n{r.explain()}"
    assert dt < 60, f"300 requests against a 20,000-entry tape took {dt:.0f} s"


# ==== file permissions =============================================================================================
@pytest.mark.parametrize("where", ["key-file", "default-key", "tape"])
def test_r13_40_keys_and_tapes_are_private_files(tmp_path, where):
    """The key lives outside the tape, mode 600, whether in a --key-file or at the default path (and its folder isn't
    open to others); the tape's own files aren't writable by others either (a tape holds keyed hashes and personal
    page text)."""
    import stat

    from contract_kit import tf
    from driver import har as mkhar
    home = tmp_path / "home"
    home.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a")], [0]))))
    extra = ["--key-file", str(tmp_path / "k.key")] if where == "key-file" else []
    old = os.umask(0o022)
    try:
        cp = tf("redact", str(raw), str(tmp_path / "t"), *extra, home=str(home))
    finally:
        os.umask(old)
    assert cp.returncode == 0, cp.stderr[-300:]
    if where == "key-file":
        paths = [tmp_path / "k.key"]
    elif where == "default-key":
        import re
        m = re.search(r"kept outside the tape: (\S+\.key)", cp.stdout)
        assert m, f"redact didn't say where the key is: {cp.stdout[-300:]}"
        key = m.group(1)
        paths = [key, os.path.dirname(key)]
    else:
        paths = [tmp_path / "t" / "tape.har", tmp_path / "t" / "trumanflow.json"]
    for p in paths:
        mode = stat.S_IMODE(os.stat(p).st_mode)
        if where != "tape":
            assert mode & 0o077 == 0, f"{p.name}: mode {oct(mode)} is open to group or others"
        else:
            assert mode & 0o022 == 0, f"{p.name}: mode {oct(mode)} is writable by group or others"


# ==== Antigravity leads on c69cac7 (one read-only pass on a scratch copy, 20:31; each counts only as reproduced here) ====
def _raw(tmp_path, *es, name="raw.har"):
    from driver import har as mkhar
    p = tmp_path / name
    p.write_text(json.dumps(mkhar(*_timed(list(es), [k * 2 for k in range(len(es))]))))
    return p


def test_r13_50_a_reseal_with_another_key_doesnt_check_a_path_email_silently(tmp_path):
    """Antigravity 1 (AC 6, no silent pass): resealing with a different --key-file drops the old hashes. The email in a
    write path (`/api/users/<email>/delete`) is then a hidden value nothing can compare, yet `values_checked` stays
    true and a delete aimed at another address exits 0 under `--fail-on values`."""
    from contract_kit import tf
    raw = _raw(tmp_path, page("/admin"), entry(method="POST", url="https://r2.example.test/api/users/jane.doe@acme-corp.io/delete", post="{}",
                                               post_mime="application/json", body='{"ok":1}', mime="application/json", rtype="Fetch"))
    assert tf("redact", str(raw), str(tmp_path / "t1"), "--key-file", str(tmp_path / "k1")).returncode == 0
    cp = tf("redact", str(tmp_path / "t1" / "tape.har"), str(tmp_path / "t2"), "--key-file", str(tmp_path / "k2"))
    assert cp.returncode == 0, cp.stderr[-300:]
    from test_attack_round2 import run
    r = run(tmp_path, str(tmp_path / "t2"), [{"method": "GET", "path": "/admin"}, {"method": "POST", "path": "/api/users/mallory@evil-corp.io/delete", "json": {}}],
            "--fail-on", "values", key=str(tmp_path / "k2"))
    assert r.rc != 0, f"a delete aimed at another address passed with values checked: {r.report.get('values_checked')}\n{r.explain()}"


def test_r13_51_key_works_on_a_tape_har_copied_away(tmp_path):
    """Antigravity 3 (CHANGELOG: "`key` checks a bare HAR's own seal"): `trumanflow key` on a tape.har copied out of
    its folder, with its key at the default path, prints the same key as for the folder."""
    from contract_kit import tf
    raw = _raw(tmp_path, page("/a"))
    assert tf("redact", str(raw), str(tmp_path / "t")).returncode == 0
    (tmp_path / "away").mkdir()
    shutil.copy(tmp_path / "t" / "tape.har", tmp_path / "away" / "tape.har")
    a = tf("key", str(tmp_path / "t"))
    b = tf("key", str(tmp_path / "away" / "tape.har"))
    assert a.returncode == 0 and b.returncode == 0 and a.stdout.strip() == b.stdout.strip(), f"folder: {a.stdout[-120:]!r}; copied HAR: exit {b.returncode} {b.stderr[-300:]}"


@pytest.mark.parametrize("q", ["operationName=Me&variables=%7B%7D", "operationName=Me&variables=%7B%22filters%22%3A%5B%5D%7D",
                               "operationName=Me&variables=%7B%7D&extensions=%7B%7D"], ids=["empty-object", "empty-list", "empty-extensions"])
def test_r13_52_graphql_get_with_empty_variables(tmp_path, q):
    """Antigravity 4: a GraphQL GET with `variables={}` (Apollo's persisted queries send it) puts an unhashable `{}` into
    the step key: `diff` raises TypeError, exit 3. The identical agent should match, exit 0."""
    from contract_kit import traceback_in
    from test_attack_round2 import run
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url="https://r2.example.test/graphql?" + q, body='{"data":{"me":null}}', mime="application/json", rtype="Fetch")], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/graphql?" + q}], "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 0 and not traceback_in(r.stdout + r.stderr), f"exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("how", ["query-brackets", "query-index", "json-array", "form-brackets"])
def test_r13_53_a_bracketed_credential_is_hidden(tmp_path, how):
    """Antigravity 5: `password[]=…`, `password[0]=…` (PHP and Rails forms), `{"password": ["…"]}`: the field's last key
    reads as `""` or `"0"`, not `password`, so the credential stays on the tape in plain text."""
    secret = "Hunter2abcXyz9"
    if how == "query-brackets":
        e = entry(url=f"https://r2.example.test/q?password%5B%5D={secret}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "query-index":
        e = entry(url=f"https://r2.example.test/q?password%5B0%5D={secret}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "json-array":
        e = entry(method="POST", url="https://r2.example.test/j", post=json.dumps({"password": [secret]}), post_mime="application/json",
                  body="{}", mime="application/json", rtype="Fetch")
    else:
        e = entry(method="POST", url="https://r2.example.test/f", post=f"user%5Bname%5D=ann&user%5Bpassword%5D={secret}", body="{}",
                  mime="application/json", rtype="Fetch")
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    from test_attack_round2 import _tape_text
    assert secret not in _tape_text(tape), f"{how}: the credential is on the tape"


def test_r13_55_a_playwright_har_opened_through_a_symlink_keeps_its_attachments(tmp_path):
    """Antigravity 10 (class 1, entry paths): a Playwright HAR (`content: "attach"`) redacted through a symlink from
    another folder inlines its attachments like the HAR it points to."""
    from contract_kit import tf
    from driver import har as mkhar
    pw = tmp_path / "pw"
    pw.mkdir()
    (pw / "body-1.json").write_text('{"items":[1,2,3]}')
    e = entry(url="https://r2.example.test/api/items", body="", mime="application/json", rtype="Fetch")
    e["response"]["content"].pop("text", None)
    e["response"]["content"]["_file"] = "body-1.json"
    (pw / "raw.har").write_text(json.dumps(mkhar(*_timed([page("/a"), e], [0, 3]))))
    (tmp_path / "elsewhere").mkdir()
    os.symlink(pw / "raw.har", tmp_path / "elsewhere" / "link.har")
    cp = tf("redact", str(tmp_path / "elsewhere" / "link.har"), str(tmp_path / "t"), "--key-file", str(tmp_path / "k"))
    assert cp.returncode == 0, cp.stderr[-300:]
    from test_attack_round2 import _tape_text
    body = json.loads(_tape_text(str(tmp_path / "t")))["log"]["entries"][1]["response"]["content"]
    assert '{"items":[1,2,3]}' in (body.get("text") or ""), f"the attachment wasn't inlined through the symlink: {body}"


def test_r13_56_scan_json_parses(tmp_path):
    """Antigravity 11: `scan --json` prints the text summary ("scan: 1 finding(s) ...") before the JSON, so its stdout
    never parses as JSON. (A URL `urlsplit` rejects is an input error, exit 2, as the contract says for a malformed
    HAR: not counted.)"""
    from contract_kit import tf
    from driver import har as mkhar
    later = entry(url="https://r2.example.test/api/keys", body=json.dumps({"key": "sk_" + "live_" + "9fQ2xLm7Pw4Zk8Rt3Vb6Nd1H"}), mime="application/json", rtype="Fetch")
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), later], [0, 2]))))
    j = tf("scan", str(raw), "--json")
    try:
        found = json.loads(j.stdout)
    except ValueError:
        found = None
    assert isinstance(found, list) and found, f"scan --json stdout isn't JSON: {j.stdout[:160]!r}"
