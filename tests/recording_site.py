"""A local site for recorder tests: a page whose unload beacon the CDP logger misses, and a fetch whose body the
page never reads. All data is synthetic. Based on QA's review repros (`review/sites/edge.py` on `review/qa`).
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html><html><head><title>beacon</title></head><body><h1>beacon</h1>
<script>
fetch('/api/unread');  // the page never reads this body
fetch('/api/read').then(r => r.json()).then(d => document.title = 'read ' + d.n);
addEventListener('pagehide', () => {
  navigator.sendBeacon('/beacon-unload', JSON.stringify({ev: 'leave'}));
  fetch('/keepalive-unload', {method: 'POST', body: 'k=1', keepalive: true});
});
%(extra)s
window.ready = true;
</script></body></html>"""


class RecordingSite:
    def __init__(self, extra_js: str = ""):
        self.hits: list[tuple[str, str]] = []
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def send(self, status, body, ctype="text/html; charset=utf-8"):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                site.hits.append(("GET", self.path))
                if self.path == "/":
                    return self.send(200, PAGE % {"extra": extra_js})
                if self.path == "/bye":
                    return self.send(200, "<!doctype html><title>bye</title>bye")
                if self.path == "/shared-idle.js":
                    return self.send(200, "onconnect = () => 0;", "application/javascript")
                if self.path.startswith("/api/"):
                    return self.send(200, json.dumps({"n": 7, "path": self.path, "pad": "x" * 2000}), "application/json")
                return self.send(404, "not found", "text/plain")

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                site.hits.append(("POST", self.path))
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
