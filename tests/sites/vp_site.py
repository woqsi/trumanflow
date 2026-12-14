"""QA 0.1.1: a local site whose requests depend on the viewport, like many real responsive sites.

`/` measures itself, then fetches `/api/bp/<bucket>` (a width breakpoint from matchMedia), and `/api/lazy` when a
block 440 px down the page enters the viewport (a lazy-load below the fold). `window.vp` holds what the page saw.
`flow(page)` is the person and the agent: open `/`, wait, then POST `/api/save` with the breakpoint it saw.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>vp</title>
<meta name=viewport content="width=device-width, initial-scale=1">
<style>body{margin:0;font:16px sans-serif} #lazy{position:absolute;top:440px;height:20px;width:100%}</style></head>
<body><h1>viewport</h1><div id=lazy>lazy</div>
<script>
const bps = [480, 768, 1024, 1280, 1440];
let bp = 0; for (const b of bps) if (matchMedia('(min-width: ' + b + 'px)').matches) bp = b;
window.vp = {w: innerWidth, h: innerHeight, dpr: devicePixelRatio, bp, lazy: false};
window.done = false;
fetch('/api/bp/' + bp).then(r => r.text()).catch(() => null).finally(() => {
  new IntersectionObserver((es, ob) => {
    if (es.some(e => e.isIntersecting)) { window.vp.lazy = true; ob.disconnect(); fetch('/api/lazy'); }
  }).observe(document.getElementById('lazy'));
  setTimeout(() => { window.done = true; }, 600);
});
</script></body></html>"""


class VpSite:
    def __init__(self):
        self.hits: list[tuple[str, str]] = []
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def send(self, body, ctype="application/json"):
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                site.hits.append(("GET", self.path))
                if self.path == "/":
                    self.send(PAGE, "text/html; charset=utf-8")
                elif self.path.startswith("/api/"):
                    self.send(json.dumps({"ok": self.path}))
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                site.hits.append(("POST", self.path))
                self.send('{"saved":true}')

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def start(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


async def flow(page, base: str, skip_save: bool = False) -> dict:
    await page.goto(base + "/", settle=0.5)
    await page.wait("window.done === true", 15)
    vp = await page.eval("window.vp")
    if not skip_save:
        await page.eval("fetch('/api/save', {method: 'POST', headers: {'Content-Type': 'application/json'}, "
                        "body: JSON.stringify({bp: window.vp.bp, lazy: window.vp.lazy})}).then(r => r.text())")
    return vp
