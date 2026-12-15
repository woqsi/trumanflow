"""QA 0.1.1: a page that streams its body slowly, so a person can leave it before it has finished loading.

`/slow` sends its head and a first half with a marker at once, then the second half (with a second marker) after
`delay` seconds. `/next` is a plain page to leave to.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FIRST = "<!doctype html><html><body><p>first-half-marker</p>" + "<!-- pad -->" * 200
SECOND = "<p>second-half-marker</p><script>window.echo='second-half-marker'</script></body></html>"


class SlowSite:
    def __init__(self, delay: float = 2.0):
        site = self
        self.hits: list[str] = []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                site.hits.append(self.path)
                if self.path == "/slow":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(FIRST) + len(SECOND)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(FIRST.encode())
                    self.wfile.flush()
                    time.sleep(delay)
                    try:
                        self.wfile.write(SECOND.encode())
                    except OSError:
                        pass
                    return
                body = b"<!doctype html><p>next</p>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def start(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
