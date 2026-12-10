"""A tiny demo shop for tests: login with a CSRF token, a session cookie, a JSON API, a popup, an iframe,
a redirect and a cache-busted XHR. Everything is synthetic.

    python tests/demo_site.py 8123
"""

from __future__ import annotations

import json
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TEST_USER = "demo-user"
TEST_PASSWORD = "not-a-real-password-123"
TEST_EMAIL = "pat.demo@shop-demo.test"

PAGE = """<!doctype html><html><head><title>{title}</title><link rel="stylesheet" href="/style.css"></head>
<body><h1>{title}</h1>{body}<script src="/app.js"></script></body></html>"""


class DemoSite:
    def __init__(self, port: int = 0):
        self.sessions: dict[str, str] = {}
        self.csrf: set[str] = set()
        self.cart: list[dict] = []
        self.hits: list[tuple[str, str]] = []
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
                self.wfile.write(data)

            def user(self):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "shop_session" and v in site.sessions:
                        return site.sessions[v]
                return None

            def do_GET(self):  # noqa: N802
                u = urlsplit(self.path)
                site.hits.append(("GET", self.path))
                if u.path == "/":
                    self.send(200, PAGE.format(title="Demo shop", body='<a id="login" href="/login">Log in</a>'
                                               '<iframe src="/frame" width="200" height="50"></iframe>'))
                elif u.path == "/frame":
                    self.send(200, "<p>an iframe</p>")
                elif u.path == "/style.css":
                    self.send(200, "body{font-family:sans-serif}", "text/css")
                elif u.path == "/app.js":
                    self.send(200, "window.appLoaded = true;", "application/javascript")
                elif u.path == "/login":
                    tok = secrets.token_urlsafe(24)
                    site.csrf.add(tok)
                    self.send(200, PAGE.format(title="Log in", body=(
                        '<form method="post" action="/login">'
                        f'<input type="hidden" name="csrf_token" value="{tok}">'
                        '<input name="username"><input name="password" type="password">'
                        '<button id="go">Log in</button></form>')))
                elif u.path == "/account":
                    who = self.user()
                    if not who:
                        self.send(302, "", headers=[("Location", "/login")])
                        return
                    self.send(200, PAGE.format(title="Your account", body=(
                        f'<p id="who">Welcome back, {TEST_EMAIL}</p><div id="orders"></div>'
                        '<button id="add" onclick="addToCart()">Add to cart</button>'
                        '<button id="help" onclick="window.open(\'/help\')">Help</button>'
                        '<script>fetch("/api/orders?_=" + Date.now()).then(r => r.json()).then(d => {'
                        'document.getElementById("orders").textContent = d.orders.length + " orders"; });'
                        'function addToCart(){ fetch("/api/cart", {method: "POST", headers: {"Content-Type":'
                        '"application/json"}, body: JSON.stringify({sku: "SKU-1", qty: 2})}).then(r => r.json())'
                        '.then(d => { document.title = "cart " + d.items; }); }</script>')))
                elif u.path == "/api/orders":
                    if not self.user():
                        self.send(401, json.dumps({"error": "login"}), "application/json")
                        return
                    self.send(200, json.dumps({"orders": [{"id": 1, "total": "19.99"}, {"id": 2, "total": "5.00"}],
                                               "access_token": "at_" + secrets.token_hex(16)}), "application/json")
                elif u.path == "/help":
                    self.send(200, PAGE.format(title="Help", body="<p>help popup</p>"))
                else:
                    self.send(404, "not found", "text/plain")

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode()
                site.hits.append(("POST", self.path))
                if self.path == "/login":
                    f = {k: v[0] for k, v in parse_qs(body).items()}
                    if f.get("csrf_token") not in site.csrf or f.get("password") != TEST_PASSWORD:
                        self.send(403, "bad login")
                        return
                    sid = secrets.token_hex(16)
                    site.sessions[sid] = f.get("username", "")
                    self.send(302, "", headers=[("Location", "/account"),
                                                ("Set-Cookie", f"shop_session={sid}; Path=/; HttpOnly")])
                elif self.path == "/api/cart":
                    if not self.user():
                        self.send(401, "{}", "application/json")
                        return
                    site.cart.append(json.loads(body or "{}"))
                    self.send(200, json.dumps({"items": len(site.cart)}), "application/json")
                else:
                    self.send(404, "not found", "text/plain")

        self.server = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    s = DemoSite(int(sys.argv[1]) if len(sys.argv) > 1 else 8123).start()
    print(f"demo shop on {s.url}  (user {TEST_USER}, password {TEST_PASSWORD})")
    threading.Event().wait()
