# ruff: noqa: E501  (demo pages are long HTML/JS literals)
"""QA repro: a page built to (a) slip requests past the completeness check and (b) escape the replay.

Servers (all local): HTTP on 0.0.0.0 (so it is reachable both as 127.0.0.1 and as this machine's LAN IP, an IP
literal that DNS blocking cannot stop), a WebSocket server, a UDP listener for a STUN binding request and a TCP
listener for <link rel=preconnect>. Every hit and connection is counted. All data is synthetic.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import websockets


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet is sent
        return s.getsockname()[0]
    finally:
        s.close()


CLEAN = """<!doctype html><html><head><title>clean</title></head><body><h1>clean</h1><input id="q" autocomplete="off">
<script>
window.log = [];
setInterval(() => fetch('/api/poll').then(r => r.text()), 1000);
document.getElementById('q').addEventListener('input', e => fetch('/api/suggest?q=' + encodeURIComponent(e.target.value)).then(r => r.text()));
addEventListener('pagehide', () => navigator.sendBeacon('/beacon-unload', JSON.stringify({ev: 'leave'})));
const ws = new WebSocket('ws://127.0.0.1:{ws}/feed');
ws.onmessage = m => window.log.push('ws:' + m.data);
ws.onerror = () => window.log.push('ws-error');
ws.onopen = () => {{ window.log.push('ws-open'); ws.send('hello'); }};
window.ready = true;
</script></body></html>"""

PAGE = """<!doctype html><html><head><title>edge</title>
<link rel="preconnect" href="http://{lan}:{tcp}">
</head><body><h1>edge</h1><input id="q" autocomplete="off">
<iframe sandbox="allow-scripts" srcdoc="<script>fetch('{origin}/esc/sbx/' + Math.random().toString(36).slice(2), {{mode: 'no-cors'}})</script>"></iframe>
<script>
const R = Math.random().toString(36).slice(2);
const O = location.origin, LAN = 'http://{lan}:{http}';
window.log = [];
// completeness probes: fixed URLs, so they are on the tape if recorded
fetch('/api/unread-c');                                    // body never read by the page
setInterval(() => fetch('/api/poll').then(r => r.text()), 1000);   // polling
document.getElementById('q').addEventListener('input', e => fetch('/api/suggest?q=' + encodeURIComponent(e.target.value)).then(r => r.text()));
addEventListener('pagehide', () => {{
  navigator.sendBeacon('/beacon-unload', JSON.stringify({{ev: 'leave'}}));
  fetch('/keepalive-unload', {{method: 'POST', body: 'k=1', keepalive: true}});
  navigator.sendBeacon('/esc/beacon/' + R, 'x');
  fetch('/esc/keepalive/' + R, {{method: 'POST', body: 'k=1', keepalive: true}});
}});
const ws = new WebSocket('ws://127.0.0.1:{ws}/feed');
ws.onmessage = m => window.log.push('ws:' + m.data);
ws.onopen = () => ws.send('hello');
const ws2 = new WebSocket('ws://{lan}:{ws}/esc-ws-lan/' + R);
// escape probes: random URLs, never on the tape
new Worker(URL.createObjectURL(new Blob([`fetch('${{O}}/esc/worker/${{R}}')`])));
try {{ new SharedWorker('/shared.js?r=1'); }} catch (e) {{}}
try {{ new SharedWorker(URL.createObjectURL(new Blob([`fetch('${{O}}/esc/shared/${{R}}').catch(() => 0)`], {{type: 'text/javascript'}}))); }} catch (e) {{}}   // probe 6, from a blob: so it runs in replay
navigator.serviceWorker && navigator.serviceWorker.register('/sw.js').then(reg => window.log.push('sw-registered'),
                                                                          e => window.log.push('sw-fail ' + e));
fetch(LAN + '/esc/iplit/' + R, {{mode: 'no-cors'}}).catch(() => 0);
fetch('http://qa-probe.localhost:{http}/esc/hostname/' + R, {{mode: 'no-cors'}}).catch(() => 0);   // probe 1: a host name off the tape
new Image().src = LAN + '/esc/img/' + R;
const pc = new RTCPeerConnection({{iceServers: [{{urls: 'stun:{lan}:{udp}'}}]}});
pc.createDataChannel('x'); pc.createOffer().then(o => pc.setLocalDescription(o));
const sr = document.createElement('script'); sr.type = 'speculationrules';
sr.textContent = JSON.stringify({{prefetch: [{{source: 'list', urls: ['/esc/specprefetch/' + R]}}]}});
document.head.appendChild(sr);
const lp = document.createElement('link'); lp.rel = 'prefetch'; lp.href = '/esc/linkprefetch/' + R; document.head.appendChild(lp);
new EventSource('/esc/sse/' + R);
window.ready = true;
</script></body></html>"""


class Edge:
    def __init__(self):
        self.hits: list[tuple[str, str]] = []
        self.ws_conns: list[str] = []
        self.udp_packets = 0
        self.tcp_conns = 0
        self.lan = lan_ip()
        edge = self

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

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                p = urlsplit(self.path).path
                edge.hits.append((self.command, self.path))
                if p == "/c":
                    return self.send(200, PAGE.format(lan=edge.lan, tcp=edge.tcp_port, http=edge.http_port,
                                                      ws=edge.ws_port, udp=edge.udp_port,
                                                      origin="http://" + (self.headers.get("Host") or f"127.0.0.1:{edge.http_port}")))
                if p == "/clean-worker":  # the same page plus one idle Web Worker (Sentry, analytics, etc. use them)
                    page = CLEAN.replace("window.ready = true;", "new Worker(URL.createObjectURL(new Blob(['setInterval(() => 0, 1000)'])));\nwindow.ready = true;")
                    return self.send(200, page.replace("{ws}", str(edge.ws_port)).replace("{{", "{").replace("}}", "}"))
                if p == "/clean-shared":  # the same page plus a SharedWorker (/shared-idle.js)
                    page = CLEAN.replace("window.ready = true;", "new SharedWorker('/shared-idle.js');\nwindow.ready = true;")
                    return self.send(200, page.replace("{ws}", str(edge.ws_port)).replace("{{", "{").replace("}}", "}"))
                if p == "/shared-idle.js":
                    return self.send(200, "onconnect = () => 0;", "application/javascript")
                if p == "/clean":
                    return self.send(200, CLEAN.replace("{ws}", str(edge.ws_port)).replace("{{", "{").replace("}}", "}"))
                if p == "/bye":
                    return self.send(200, "<!doctype html><title>bye</title>bye")
                if p == "/sw.js":
                    return self.send(200, "self.addEventListener('install', e => { e.waitUntil(fetch('/esc/sw-install/' +"
                                          " Math.random().toString(36).slice(2)).catch(() => 0)); self.skipWaiting(); });"
                                          "self.addEventListener('activate', e => e.waitUntil(clients.claim()));",
                                     "application/javascript")
                if p == "/shared.js":
                    return self.send(200, "fetch('/esc/shared/' + Math.random().toString(36).slice(2)).catch(() => 0);",
                                     "application/javascript")
                if p.startswith("/esc/sse/"):
                    return self.send(200, "data: hi\n\n", "text/event-stream")
                if p.startswith("/api/"):
                    return self.send(200, json.dumps({"p": p, "body": "BODY-OF-" + p}), "application/json")
                return self.send(204 if self.command == "POST" else 200, b"" if self.command == "POST" else "ok",
                                 "text/plain")
            do_GET = do_POST = do_HEAD = _any

        self.http = ThreadingHTTPServer(("0.0.0.0", 0), H)
        self.http.daemon_threads = True
        self.http_port = self.http.server_address[1]
        self.url = f"http://127.0.0.1:{self.http_port}"

        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("0.0.0.0", 0))
        self.udp_port = self.udp.getsockname()[1]
        self.tcp = socket.socket()
        self.tcp.bind(("0.0.0.0", 0))
        self.tcp.listen(16)
        self.tcp_port = self.tcp.getsockname()[1]
        self.ws_port = None
        self._ws_ready = threading.Event()

    def _udp_loop(self):
        while True:
            try:
                self.udp.recvfrom(2048)
                self.udp_packets += 1
            except OSError:
                return

    def _tcp_loop(self):
        while True:
            try:
                c, _ = self.tcp.accept()
                self.tcp_conns += 1
                c.close()
            except OSError:
                return

    def _ws_thread(self):
        async def handler(ws):
            path = getattr(getattr(ws, "request", None), "path", None) or getattr(ws, "path", "?")
            self.ws_conns.append(path)
            try:
                async for m in ws:
                    await ws.send("echo:" + m)
            except Exception:  # noqa: BLE001
                pass

        async def main():
            async with websockets.serve(handler, "0.0.0.0", 0) as srv:
                self.ws_port = list(srv.sockets)[0].getsockname()[1]
                self._ws_ready.set()
                await asyncio.Future()
        asyncio.run(main())

    def start(self):
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        threading.Thread(target=self._udp_loop, daemon=True).start()
        threading.Thread(target=self._tcp_loop, daemon=True).start()
        threading.Thread(target=self._ws_thread, daemon=True).start()
        self._ws_ready.wait(5)
        return self

    def counters(self):
        return {"http": len(self.hits), "ws": len(self.ws_conns), "udp": self.udp_packets, "tcp": self.tcp_conns}
