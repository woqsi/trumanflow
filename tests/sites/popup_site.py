"""QA 0.1.1 site (woqsi/ops#172): popups with and without an opener, in a row, closing themselves, opening another
popup, and carrying a cross-site iframe and a dedicated worker. Stdlib only; binds 127.0.0.1. The iframe is served
from http://localhost:<port>, a different site, so Chrome puts it in its own process (an out-of-process iframe).

    site = PopupSite().start(); site.url; site.hits; site.stop()
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = "<!doctype html><html><head><meta charset=utf-8><title>{t}</title></head><body>{b}</body></html>"


def pages(port: int) -> dict:
    other = f"http://localhost:{port}"
    home = (
        '<a id=help href=/help target=_blank>Help</a> '
        '<a id=help-opener href=/help target=_blank rel=opener>Help (opener)</a> '
        '<a id=help-noref href=/help target=_blank rel=noreferrer>Help (noreferrer)</a> '
        "<button id=helpjs onclick=\"window.open('/help')\">Help (script)</button> "
        "<button id=helpjs-noopener onclick=\"window.open('/help', '_blank', 'noopener')\">Help (noopener)</button>"
        '<p><a id=row1 href=/row/1 target=_blank>row 1</a> <a id=row2 href=/row/2 target=_blank rel=noreferrer>row 2'
        "</a> <button id=row3 onclick=\"window.open('/row/3', '_blank', 'noopener')\">row 3</button></p>"
        '<p><a id=bye href=/bye target=_blank>closes itself</a> <a id=nest href=/nest/1 target=_blank>nested</a> '
        '<a id=frames href=/frames target=_blank>frames</a> '
        '<a id=frames-op href=/frames target=_blank rel=opener>frames (opener)</a></p>')
    return {
        "/": ("text/html", PAGE.format(t="Shop", b=home)),
        "/help": ("text/html", PAGE.format(t="Help", b="<p id=helptext>Returns within 30 days.</p>")),
        "/row/1": ("text/html", PAGE.format(t="Row", b="<p id=helptext>row 1</p>")),
        "/row/2": ("text/html", PAGE.format(t="Row", b="<p id=helptext>row 2</p>")),
        "/row/3": ("text/html", PAGE.format(t="Row", b="<p id=helptext>row 3</p>")),
        "/bye": ("text/html", PAGE.format(t="Bye", b="<p id=helptext>bye</p><script>setTimeout(() => window.close(), "
                                                    "500)</script>")),
        "/nest/1": ("text/html", PAGE.format(t="Nest", b="<p id=helptext>nest 1</p>"
                                                         "<a id=next href=/nest/2 target=_blank>next</a>")),
        "/nest/2": ("text/html", PAGE.format(t="Nest", b="<p id=helptext>nest 2</p>")),
        "/frames": ("text/html", PAGE.format(t="Frames", b=(
            f'<p id=helptext>frames</p><p id=wres>...</p><iframe id=f src="{other}/framed"></iframe>'
            "<script>const w = new Worker('/w.js'); w.onmessage = e => "
            "document.getElementById('wres').textContent = e.data</script>"))),
        "/blobw": ("text/html", PAGE.format(t="Blob worker", b=(
            "<p id=helptext>blob worker</p><p id=wres>...</p><script>const src = `fetch('${location.origin}/api/w')"
            ".then(r => r.text()).then(t => postMessage(t))`; const w = new Worker(URL.createObjectURL(new Blob([src], "
            "{type: 'text/javascript'}))); w.onmessage = e => document.getElementById('wres').textContent = e.data"
            "</script>"))),
        "/w.js": ("text/javascript", "fetch('/api/w').then(r => r.text()).then(t => postMessage(t))"),
        "/api/w": ("text/plain", "worker ok"),
        "/framed": ("text/html", PAGE.format(t="Framed", b="<p id=ftext>...</p><script>fetch('/api/f').then(r => "
                                                           "r.text()).then(t => document.getElementById('ftext')"
                                                           ".textContent = t)</script>")),
        "/api/f": ("text/plain", "frame ok"),
    }


class PopupSite:
    def __init__(self):
        self.hits: list = []
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                site.hits.append((time.time(), self.headers.get("Host", ""), self.path))
                ctype, body = site.pages.get(self.path, ("text/html", None))
                b = (body or PAGE.format(t="Not found", b="")).encode()
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Type", f"{ctype}; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(b)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        self.pages = pages(self.port)

    def start(self) -> PopupSite:
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
