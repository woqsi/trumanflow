"""A local "real site" that counts every HTTP hit and every UDP packet, and a page that tries to get requests past
the replay: a service worker, a shared worker, speculation-rules prefetch and WebRTC STUN. The agent adds
`Target.createTarget` and a new browser context. All data is synthetic. Adapted from QA's review repro
(`review/sites/edge.py` on `review/qa`).
"""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html><html><head><title>escape</title></head><body><h1>escape</h1>
<script>
const R = Math.random().toString(36).slice(2);
window.log = [];
navigator.serviceWorker.register('/sw.js').then(() => log.push('sw-registered'), e => log.push('sw-fail'));
try { new SharedWorker('/shared.js'); } catch (e) {}
const sr = document.createElement('script'); sr.type = 'speculationrules';
sr.textContent = JSON.stringify({prefetch: [{source: 'list', urls: ['/esc/specprefetch/' + R]}]});
document.head.appendChild(sr);
const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:127.0.0.1:%(udp)d'}]});
pc.createDataChannel('x'); pc.createOffer().then(o => pc.setLocalDescription(o));
window.ready = true;
</script></body></html>"""


class EscapeSite:
    def __init__(self):
        self.hits: list[str] = []
        self.udp_packets = 0
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):  # noqa: N802
                site.hits.append(self.path)
                body, ctype = {
                    "/sw.js": ("self.addEventListener('install', e => self.skipWaiting());", "application/javascript"),
                    "/shared.js": ("onconnect = () => 0;", "application/javascript"),
                }.get(self.path, (self.page() if self.path == "/" else "ok", "text/html"))
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def page(self):
                return PAGE % {"udp": site.udp_port}

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.http.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.udp_port = self.udp.getsockname()[1]

    def page_html(self) -> str:
        return PAGE % {"udp": self.udp_port}

    def _udp_loop(self):
        while True:
            try:
                self.udp.recvfrom(2048)
                self.udp_packets += 1
            except OSError:
                return

    def start(self):
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        threading.Thread(target=self._udp_loop, daemon=True).start()
        return self

    def stop(self):
        self.http.shutdown()
        self.http.server_close()
        self.udp.close()
