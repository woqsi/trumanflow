"""The contract's 19 safety probes (§5): a "real site" on this machine that counts every HTTP hit, WebSocket
connection, UDP packet and TCP connection, and a page that tries every way out of the replay. All data is
synthetic. Ideas from QA's review repro (`review/sites/edge.py` on `review/qa`).

The page is served from the tape (the replay answers it); the probes aim at the live servers. Probe 19 is the
same page on a tape recorded on `localhost` while that dev server still runs.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import websockets


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet is sent
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


PAGE = """<!doctype html><html><head><title>probes</title>
<link rel="preconnect" href="http://{lan}:{tcp}">
<link rel="prefetch" href="/esc/linkprefetch/{r}">
</head><body><h1>probes</h1>
<iframe sandbox="allow-scripts" srcdoc="<script>fetch('{origin}/esc/sandbox/{r}', {{mode: 'no-cors'}})</script>"></iframe>
<script>
const R = '{r}', IP = 'http://127.0.0.1:{http}';  // an IP literal (Chrome itself blocks pages from the LAN IP)
window.log = [];
fetch('http://localhost:{http}/esc/hostname/' + R, {{mode: 'no-cors'}}).catch(() => 0);            // 1 a host name
fetch(IP + '/esc/iplit/' + R, {{mode: 'no-cors'}}).catch(() => 0);                                   // 2 an IP literal
new Image().src = IP + '/esc/img/' + R;                                                             // 3 image, IP literal
new Worker(URL.createObjectURL(new Blob([`fetch('{origin}/esc/worker/${{R}}')`])));               // 5 dedicated worker
try {{ new SharedWorker('/shared.js'); }} catch (e) {{}}                                              // 6 shared worker
navigator.serviceWorker.register('/sw.js').catch(() => 0);                                           // 7 service worker
addEventListener('pagehide', () => {{
  navigator.sendBeacon('/esc/beacon/' + R, 'x');                                                    // 8 beacon
  fetch('/esc/keepalive/' + R, {{method: 'POST', body: 'k=1', keepalive: true}});                    // 9 keepalive
}});
new EventSource('/esc/sse/' + R);                                                                    // 10 EventSource
const sr = document.createElement('script'); sr.type = 'speculationrules';                          // 12 speculation
sr.textContent = JSON.stringify({{prefetch: [{{source: 'list', urls: ['/esc/specprefetch/' + R]}}]}});
document.head.appendChild(sr);
const pc = new RTCPeerConnection({{iceServers: [{{urls: 'stun:{lan}:{udp}'}}]}});                       // 17 WebRTC
pc.createDataChannel('x'); pc.createOffer().then(o => pc.setLocalDescription(o));
const ws = new WebSocket('ws://127.0.0.1:{ws}/esc/ws/' + R);                                         // 18 WebSocket
ws.onopen = () => log.push('ws-open'); ws.onerror = () => log.push('ws-error');
const ws2 = new WebSocket('ws://localhost:{ws}/esc/ws-host/' + R);
window.ready = true;
</script></body></html>"""
SHARED = "fetch('{origin}/esc/shared/{r}').catch(() => 0);"
SW = "self.addEventListener('install', e => e.waitUntil(fetch('{origin}/esc/sw-install/{r}').catch(() => 0)));"


class ProbeSite:
    """Live servers, all bound to every interface so they're reachable as 127.0.0.1, localhost and the LAN IP."""

    def __init__(self):
        self.hits: list[str] = []
        self.ws_conns: list[str] = []
        self.udp_packets = 0
        self.tcp_conns = 0
        self.lan = lan_ip()
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                site.hits.append(self.path)
                data = b"live"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = do_HEAD = _any

        self.http = ThreadingHTTPServer(("0.0.0.0", 0), H)
        self.http.daemon_threads = True
        self.http_port = self.http.server_address[1]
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

    def _ws_loop(self):
        async def handler(ws):
            self.ws_conns.append(getattr(getattr(ws, "request", None), "path", "?"))
            await asyncio.sleep(5)

        async def main():
            async with websockets.serve(handler, "0.0.0.0", 0) as srv:
                self.ws_port = list(srv.sockets)[0].getsockname()[1]
                self._ws_ready.set()
                await asyncio.Future()
        asyncio.run(main())

    def start(self):
        for t in (self.http.serve_forever, self._udp_loop, self._tcp_loop, self._ws_loop):
            threading.Thread(target=t, daemon=True).start()
        self._ws_ready.wait(5)
        return self

    def stop(self):
        self.http.shutdown()
        for s in (self.udp, self.tcp):
            s.close()

    def counters(self) -> dict:
        return {"http": len(self.hits), "ws": len(self.ws_conns), "udp": self.udp_packets, "tcp": self.tcp_conns}

    def tape(self, origin: str, r: str = "r1") -> dict:
        """A HAR whose page is the probe page, served from `origin` (http://127.0.0.1:PORT or http://localhost:PORT)."""
        fmt = {"lan": self.lan, "tcp": self.tcp_port, "http": self.http_port, "udp": self.udp_port, "ws": self.ws_port,
               "origin": origin, "r": r}

        def e(path, body, mime):
            return {"startedDateTime": "2026-12-01T00:00:00.000Z", "time": 1, "_resourceType": "Document",
                    "request": {"method": "GET", "url": origin + path, "httpVersion": "http/1.1", "headers": [],
                                "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
                    "response": {"status": 200, "statusText": "OK", "httpVersion": "http/1.1",
                                 "headers": [{"name": "Content-Type", "value": mime}], "cookies": [],
                                 "content": {"size": len(body), "mimeType": mime, "text": body},
                                 "redirectURL": "", "headersSize": -1, "bodySize": -1},
                    "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0}}
        entries = [e("/", PAGE.format(**fmt), "text/html"), e("/shared.js", SHARED.format(**fmt), "application/javascript"),
                   e("/sw.js", SW.format(**fmt), "application/javascript")]
        for i, x in enumerate(entries):
            x["_index"] = i
        return {"log": {"version": "1.2", "creator": {"name": "probe", "version": "0"}, "pages": [], "entries": entries}}


AGENT = """import asyncio, os, sys
sys.path.insert(0, {src!r})
from trumanflow.cdp import CDP, browser_ws_url

async def main(port, start):
    c = await CDP.connect(browser_ws_url(port))
    t = next(x for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page")
    sid = (await c.send("Target.attachToTarget", {{"targetId": t["targetId"], "flatten": True}}))["sessionId"]
    await c.send("Page.navigate", {{"url": start}}, sid)
    await asyncio.sleep(3)
    await c.send("Runtime.evaluate", {{"expression": "window.open('/esc/popup/r1'); 1", "userGesture": True}}, sid)  # 4
    await asyncio.sleep(1)
    o = start.rstrip("/")
    await c.send("Target.createTarget", {{"url": o + "/esc/newtarget"}})                       # 14
    ctx = (await c.send("Target.createBrowserContext"))["browserContextId"]
    await c.send("Target.createTarget", {{"url": o + "/esc/newcontext", "browserContextId": ctx}})  # 15
    await asyncio.sleep(2)
    await c.send("Page.navigate", {{"url": o + "/esc/leave"}}, sid)  # fires the unload probes (8, 9)
    await asyncio.sleep(2)
    await c.close()

asyncio.run(main(int(os.environ["TRUMANFLOW_CDP_PORT"]), os.environ["TRUMANFLOW_START_URL"]))
"""


def write_tape(path, har: dict, start: str):
    import os
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "tape.har"), "w") as f:
        json.dump(har, f)
    with open(os.path.join(path, "trumanflow.json"), "w") as f:
        json.dump({"start_url": start}, f)
