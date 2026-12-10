# ruff: noqa: E501  (demo pages are long HTML/JS literals)
"""QA contract site: one local server with a page per acceptance criterion that needs a browser. All synthetic.

    python tests/sites/contract_site.py 8140

Pages (each is recorded on its own tape by the contract tests):
  /beacon       sendBeacon and a keepalive fetch on pagehide, plus one XHR (AC 9, 37)
  /auto         autocomplete box (one request per keystroke) and 1 s polling (AC 10)
  /list?page=N  paginated list; /api/search?q= (AC 11)
  /gen          client-generated values: randomUUID, Date.now, Math.random, ISO now, utm_*, gclid (AC 12)
  /oauth        builds a random 32-char state and a PKCE challenge, then /authorize and /token (AC 12)
  /pay          recipients (UUIDs) and slots (dates 6 and 7 days ahead) from the API, then POST /api/transfer (AC 5-7, 13)
  /csrf         a per-load CSRF token in a hidden input, sent back with the order (AC 15)
  /seq          two writes, one awaited after the other, on an instant endpoint (order precision)
  /concurrent   3 XHRs fired at once on load, each with a random server delay (AC 17)
  /latency      a feed that prefetches the next page only while the first is still pending (AC 22)
  /forgot       links to /reset/<token>; loads /static/app.<32 hex>.js (AC 27)
  /upload       multipart form with text parts and a file (AC 26)
  /mixed        a script from a refused port: status 0 with loadingFailed (AC 38)
  /unread       a fetch whose body the page never reads (AC 38)
  /ws           opens a WebSocket (AC 40)
"""

from __future__ import annotations

import datetime as dt
import json
import random
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

RECIPIENTS = [{"id": "7f1c2e3a-4b5d-4e6f-8a9b-0c1d2e3f4a5b", "name": "Acme Rent LLC"},
              {"id": "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d", "name": "Other Payee Inc"}]
ASSET = "/static/app.3f9a8c1d2e4b5a69788796a5b4c3d2e1.js"


def page(title: str, body: str, script: str = "") -> str:
    return (f"<!doctype html><html><head><meta charset=utf-8><title>{title}</title></head><body><h1>{title}</h1>"
            f"{body}<script>window.log = []; {script}\nwindow.ready = true;</script></body></html>")


PAGES = {
    "/": page("QA contract site", "<a href='/beacon'>beacon</a>"),
    "/bye": page("bye", "bye"),
    "/beacon": page("beacon", "<p>beacon page</p>", """
fetch('/api/hello').then(r => r.json()).then(j => window.log.push(j));
addEventListener('pagehide', () => {
  navigator.sendBeacon('/beacon-unload', JSON.stringify({ev: 'leave'}));
  fetch('/keepalive-unload', {method: 'POST', body: 'k=1', keepalive: true, headers: {'Content-Type': 'application/x-www-form-urlencoded'}});
});"""),
    "/auto": page("auto", "<input id=q autocomplete=off><ul id=s></ul>", """
setInterval(() => fetch('/api/poll').then(r => r.text()), 1000);
document.getElementById('q').addEventListener('input', e =>
  fetch('/api/suggest?q=' + encodeURIComponent(e.target.value)).then(r => r.json())
    .then(j => { document.getElementById('s').textContent = j.items.join(', '); }));"""),
    "/gen": page("gen", "<p>generated values</p>", """
fetch('/api/event', {method: 'POST', headers: {'Content-Type': 'application/json'},
  // A2.2: a UUID in a write body is generated only under a client-id name (idempotency_key, request_id, ...)
  body: JSON.stringify({idempotency_key: crypto.randomUUID(), t: Date.now(), r: Math.random(), at: new Date().toISOString(), kind: 'view'})})
  .then(r => r.json()).then(j => window.log.push(j));
// A1.3b: a Math.random() decimal is "generated" everywhere: in the POST body above (r) and in this GET query (rq)
fetch('/api/track?v=1&rq=' + Math.random() + '&utm_source=news&utm_campaign=dec&gclid=' + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2))
  .then(r => r.text());"""),
    "/oauth": page("oauth", "<p>sign in</p>", """
const b64 = a => btoa(String.fromCharCode(...a)).replace(/[+/=]/g, c => ({'+': '-', '/': '_', '=': ''})[c]);
const state = b64(crypto.getRandomValues(new Uint8Array(24)));            // 32 chars
const verifier = b64(crypto.getRandomValues(new Uint8Array(32)));
crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)).then(d => {
  const challenge = b64(new Uint8Array(d));
  return fetch('/authorize?client_id=qa-app&response_type=code&state=' + state + '&code_challenge=' + challenge + '&code_challenge_method=S256')
    .then(r => r.json())
    .then(j => fetch('/token', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
                                body: 'grant_type=authorization_code&code=' + j.code + '&code_verifier=' + verifier + '&state=' + state}))
    .then(r => r.json()).then(j => window.log.push(j));
});"""),
    "/pay": page("pay", "<p>pay</p>", """
window.pay = async (pick, slot, amount, to) => {
  const rec = await fetch('/api/recipients').then(r => r.json());
  const slots = await fetch('/api/slots').then(r => r.json());
  return fetch('/api/transfer', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({recipient_id: rec[pick].id, date: slots[slot], amount: amount, to: to, memo: 'rent'})}).then(r => r.json());
};"""),
    "/seq": page("seq", "<p>one, then the other</p>", """
window.seq = async (first, second) => {
  await fetch('/api/step-' + first, {method: 'POST'}).then(r => r.text());
  await fetch('/api/step-' + second, {method: 'POST'}).then(r => r.text());
  return 'done';
};"""),
    "/concurrent": page("concurrent", "<p>three at once</p>", """
Promise.all(['/api/c1', '/api/c2', '/api/c3'].map(u => fetch(u).then(r => r.json()))).then(a => window.log.push(a));"""),
    "/latency": page("latency", "<p>feed</p>", """
let first = true, n = 1;
const tick = setInterval(() => { if (first) { n += 1; if (n <= 4) fetch('/api/feed/' + n).then(r => r.text()); } }, 300);
fetch('/api/feed/1').then(r => r.text()).then(() => { first = false; clearInterval(tick); window.log.push('feed-1-done'); });"""),
    "/forgot": page("forgot", "<a id=reset href='/reset/{reset_token}'>reset your password</a><script src='" + ASSET + "'></script>"),
    "/upload": page("upload", "<p>upload</p>", """
window.upload = (titleName, title) => {
  const fd = new FormData();
  fd.append(titleName, title);
  fd.append('note', 'quarterly numbers');
  fd.append('attachment', new File(['col1,col2\\n1,2\\n'], 'data.csv', {type: 'text/csv'}));
  return fetch('/api/upload', {method: 'POST', body: fd}).then(r => r.json());
};"""),
    "/mixed": page("mixed", "<p>a script that can't load</p><script src='http://127.0.0.1:9/never.js'></script>"),
    "/unread": page("unread", "<p>fire and forget</p>", "fetch('/api/unread-body');"),
    "/ws": page("ws", "<p>websocket</p>", """
const ws = new WebSocket('ws://' + location.hostname + ':{ws_port}/feed');
ws.onopen = () => window.log.push('ws-open'); ws.onerror = () => window.log.push('ws-error');"""),
}


class ContractSite:
    def __init__(self, port: int = 0, ws_port: int = 9):
        self.hits: list[tuple[str, str]] = []
        self.reset_token = "rst" + secrets.token_hex(14)
        self.ws_port = ws_port
        self.csrf = secrets.token_urlsafe(18)
        today = dt.date.today()
        self.slots = [(today + dt.timedelta(days=6)).isoformat(), (today + dt.timedelta(days=7)).isoformat()]
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def send(self, status, body, ctype="text/html; charset=utf-8", headers=()):
                data = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def j(self, obj, status=200):
                return self.send(status, json.dumps(obj), "application/json")

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
                u = urlsplit(self.path)
                p, q = u.path, parse_qs(u.query)
                site.hits.append((self.command, self.path))
                if p in PAGES and self.command == "GET":
                    html = PAGES[p].replace("{reset_token}", site.reset_token).replace("{ws_port}", str(site.ws_port))
                    return self.send(200, html)
                if p == "/list":
                    pg = int(q.get("page", ["1"])[0])
                    return self.send(200, page(f"list page {pg}", f"<ul><li>item {pg * 10}</li></ul>"
                                               f"<a id=next href='/list?page={pg + 1}'>next</a>"))
                if p == "/api/search":
                    term = q.get("q", [""])[0]
                    return self.j({"q": term, "results": [f"{term} one", f"{term} two"]})
                if p == "/api/hello":
                    return self.j({"hello": "world"})
                if p == "/api/poll":
                    return self.j({"t": "tick"})
                if p == "/api/suggest":
                    term = q.get("q", [""])[0]
                    return self.j({"items": [term + " pro", term + " air"]})
                if p in ("/beacon-unload", "/keepalive-unload", "/api/track"):
                    return self.send(204, b"")
                if p == "/api/event":
                    return self.j({"ok": True})
                if p == "/authorize":
                    return self.j({"code": "qa-code-1"})
                if p == "/token":
                    return self.j({"access_token": "at-" + secrets.token_hex(12), "token_type": "bearer"})
                if p == "/api/recipients":
                    return self.j(RECIPIENTS)
                if p == "/api/slots":
                    return self.j(site.slots)
                if p == "/api/transfer":
                    return self.j({"ok": True, "ref": "T-1001"})
                if p == "/csrf":
                    site.csrf = secrets.token_urlsafe(18)
                    return self.send(200, page("csrf", f"<form id=f><input type=hidden name=csrf_token value='{site.csrf}'>"
                                                       "<input name=item value='book-7'></form>", """
window.order = () => { const f = new FormData(document.getElementById('f'));
  return fetch('/api/order', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
                               body: new URLSearchParams(f).toString()}).then(r => r.json()); };"""))
                if p == "/api/order":
                    ok = parse_qs(body).get("csrf_token", [""])[0] == site.csrf
                    return self.j({"ok": ok})
                if p in ("/api/c1", "/api/c2", "/api/c3"):
                    time.sleep(random.uniform(0.05, 0.3))
                    return self.j({"p": p})
                if p.startswith("/api/feed/"):
                    time.sleep(1.0)
                    return self.j({"page": p.rsplit("/", 1)[1]})
                if p.startswith("/reset/"):
                    return self.send(200, page("reset", "<form><input name=newpw></form>"))
                if p == ASSET:
                    return self.send(200, "window.appLoaded = true;", "application/javascript")
                if p.startswith("/api/step-"):
                    return self.j({"step": p.rsplit("-", 1)[1]})
                if p == "/api/upload":
                    return self.j({"ok": True, "bytes": len(body)})
                if p == "/api/unread-body":
                    return self.j({"marker": "UNREAD-BODY-MARKER"})
                if p == "/favicon.ico":
                    return self.send(404, b"")
                return self.send(404, "nope", "text/plain")
            do_GET = do_POST = do_HEAD = _any

        self.server = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    s = ContractSite(int(sys.argv[1]) if len(sys.argv) > 1 else 8140).start()
    print(s.url, flush=True)
    threading.Event().wait()
