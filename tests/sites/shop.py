# ruff: noqa: E501  (demo pages are long HTML/JS literals)
"""QA repro: a two-origin demo shop for replay fidelity, matching and report tests. All data is synthetic.

Origin A (the shop) and origin B (a cross-origin API that needs a CORS preflight) run on two local ports.
Every hit is logged in `hits`, so a test can tell whether anything reached the "real site" during replay.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

rng = random.Random(7)
MEDIA = bytes(rng.randrange(256) for _ in range(4096))
PNG = b"\x89PNG\r\n\x1a\n" + bytes(rng.randrange(256) for _ in range(200_000))
BIG = json.dumps({"rows": [{"i": i, "v": "x" * 40} for i in range(100_000)]})  # ~5.6 MB


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:16]


INDEX = """<!doctype html><html><head><title>QA shop</title></head><body><h1>QA shop</h1>
<form id="search" method="post" action="/search"><input name="q"><button>Search</button></form>
</body></html>"""


class Shop:
    def __init__(self):
        self.hits: list[tuple[str, str, str]] = []
        self.counter = 0
        shop = self

        def handler(origin_name):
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

                def body(self):
                    n = int(self.headers.get("Content-Length") or 0)
                    return self.rfile.read(n).decode("utf-8", "replace") if n else ""

                def cors(self):
                    o = self.headers.get("Origin") or "*"
                    return [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")]

                def do_OPTIONS(self):  # noqa: N802
                    shop.hits.append((origin_name, "OPTIONS", self.path))
                    self.send(204, b"", headers=self.cors() + [
                        ("Access-Control-Allow-Methods", "POST, GET"),
                        ("Access-Control-Allow-Headers", "Content-Type, X-Custom")])

                def do_GET(self):  # noqa: N802
                    u = urlsplit(self.path)
                    p = u.path
                    shop.hits.append((origin_name, "GET", self.path))
                    if origin_name == "B":
                        return self.send(404, "", headers=self.cors())
                    if p == "/":
                        return self.send(200, INDEX)
                    if p == "/api/items":
                        q = parse_qs(u.query)
                        return self.send(200, json.dumps({"a": q.get("a"), "b": q.get("b"), "items": ["x", "y"]}),
                                         "application/json")
                    if p == "/api/counter":
                        shop.counter += 1
                        return self.send(200, json.dumps({"n": shop.counter}), "application/json")
                    if p == "/redir":
                        return self.send(302, "", headers=[("Location", "/landing"),
                                                           ("Set-Cookie", "flag=from-redirect; Path=/")])
                    if p == "/landing":
                        return self.send(200, "<!doctype html><title>landing</title><p id=c></p>"
                                              "<script>document.getElementById('c').textContent=document.cookie</script>")
                    if p == "/media.bin":
                        rng_h = self.headers.get("Range")
                        if rng_h and rng_h.startswith("bytes="):
                            a, b = rng_h[6:].split("-")
                            a, b = int(a), int(b or len(MEDIA) - 1)
                            return self.send(206, MEDIA[a:b + 1], "application/octet-stream",
                                             [("Content-Range", f"bytes {a}-{b}/{len(MEDIA)}"), ("Accept-Ranges", "bytes")])
                        return self.send(200, MEDIA, "application/octet-stream")
                    if p == "/gz":
                        return self.send(200, gzip.compress(json.dumps({"gz": "hello-gzip"}).encode()),
                                         "application/json", [("Content-Encoding", "gzip")])
                    if p == "/big.json":
                        return self.send(200, BIG, "application/json")
                    if p == "/img.png":
                        return self.send(200, PNG, "image/png")
                    if p.startswith("/product/"):
                        slug = p.split("/")[2]
                        return self.send(200, f"<!doctype html><title>{slug}</title><h1 id=h>Product {slug}</h1>"
                                              f"<p>The {slug} is our best laptop.</p>")
                    if p == "/sw.js":
                        return self.send(200, "self.addEventListener('fetch', e => { if (e.request.url.endsWith('/via-sw'))"
                                              " e.respondWith(fetch('/sw-upstream')); });", "application/javascript")
                    if p == "/sw-upstream":
                        return self.send(200, json.dumps({"sw": "upstream-body"}), "application/json")
                    return self.send(404, "nope", "text/plain")

                def do_POST(self):  # noqa: N802
                    u = urlsplit(self.path)
                    p = u.path
                    b = self.body()
                    shop.hits.append((origin_name, "POST", self.path))
                    if origin_name == "B":
                        return self.send(200, json.dumps({"cross": "origin-b", "got": b}), "application/json",
                                         self.cors())
                    if p == "/api/cart":
                        item = parse_qs(b).get("item", ["?"])[0]
                        return self.send(200, json.dumps({"cart": item}), "application/json")
                    if p == "/api/transfer":
                        d = json.loads(b or "{}")
                        return self.send(200, json.dumps({"ok": True, "sent": d.get("amount"), "to": d.get("to")}),
                                         "application/json")
                    if p == "/search":
                        q = parse_qs(b).get("q", [""])[0]
                        return self.send(200, f"<!doctype html><title>results</title><h1>Results for {q}</h1>"
                                              f"<a id=p href='/product/{q}-pro-14'>{q} Pro 14</a>")
                    if p == "/collect":
                        return self.send(204, b"")
                    return self.send(404, "nope", "text/plain")
            return H

        self.a = ThreadingHTTPServer(("127.0.0.1", 0), handler("A"))
        self.b = ThreadingHTTPServer(("127.0.0.1", 0), handler("B"))
        for s in (self.a, self.b):
            s.daemon_threads = True
        self.url_a = f"http://127.0.0.1:{self.a.server_address[1]}"
        self.url_b = f"http://127.0.0.1:{self.b.server_address[1]}"

    def start(self):
        for s in (self.a, self.b):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        return self

    def stop(self):
        for s in (self.a, self.b):
            s.shutdown()
            s.server_close()


if __name__ == "__main__":
    s = Shop().start()
    print(json.dumps({"a": s.url_a, "b": s.url_b}), flush=True)
    with open(os.environ.get("SHOP_HITS", "/dev/null"), "w"):
        pass
    threading.Event().wait()
