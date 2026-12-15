"""QA attack tool (woqsi/ops#172): a DevTools Protocol proxy in front of a Chrome that delays chosen replies or
commands on target sessions, to test trumanflow's 2 s pre-resume cap and its late reply collection.

    python cdp_delay_proxy.py CHROME_PORT RULES_JSON

RULES_JSON, for example {"reply": {"Fetch.enable": 2.5}, "command": {"Fetch.enable": 3}}:
  reply    hold Chrome's reply to these commands for N seconds (Chrome has already applied the command);
  command  hold the command itself for N seconds before Chrome sees it (later commands overtake it).
Only messages with a sessionId (targets, not the browser) are delayed; every WebSocket connection through the proxy is
affected, so an agent that must not be slowed connects to Chrome's own port. HTTP /json/* is passed through with the
port rewritten. Prints "READY <port>" once listening; logs each delay to stderr.
"""

import asyncio
import json
import sys
import time
import urllib.request

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.datastructures import Headers
from websockets.http11 import Response

chrome_port, rules = int(sys.argv[1]), json.loads(sys.argv[2])
listen = 0


def log(msg):
    print(f"{time.time():.2f} {msg}", file=sys.stderr, flush=True)


def process_request(connection, request):
    if request.path.startswith("/json"):
        with urllib.request.urlopen(f"http://127.0.0.1:{chrome_port}{request.path}", timeout=5) as r:
            body = r.read().decode()
        body = body.replace(f"127.0.0.1:{chrome_port}", f"127.0.0.1:{listen}").replace(f"localhost:{chrome_port}",
                                                                                       f"127.0.0.1:{listen}")
        b = body.encode()
        return Response(200, "OK", Headers({"Content-Type": "application/json", "Content-Length": str(len(b))}), b)
    return None


async def handler(ws):
    async with connect(f"ws://127.0.0.1:{chrome_port}{ws.request.path}", max_size=None, ping_interval=None) as up:
        methods: dict = {}

        async def later(dst, raw, d, what):
            await asyncio.sleep(d)
            log(f"released {what} after {d}s")
            try:
                await dst.send(raw)
            except Exception:  # noqa: BLE001  (the connection closed meanwhile)
                pass

        async def c2u():
            async for raw in ws:
                m = json.loads(raw)
                if m.get("sessionId") and "id" in m:
                    methods[m["id"]] = m.get("method")
                    d = rules.get("command", {}).get(m.get("method"))
                    if d:
                        log(f"holding command {m.get('method')} id={m['id']}")
                        asyncio.create_task(later(up, raw, d, f"command {m.get('method')}"))
                        continue
                await up.send(raw)

        async def u2c():
            async for raw in up:
                m = json.loads(raw)
                if "id" in m and m["id"] in methods:
                    meth = methods.pop(m["id"])
                    d = rules.get("reply", {}).get(meth)
                    if d:
                        log(f"holding reply to {meth} id={m['id']}")
                        asyncio.create_task(later(ws, raw, d, f"reply to {meth}"))
                        continue
                await ws.send(raw)

        tasks = [asyncio.create_task(c2u()), asyncio.create_task(u2c())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in tasks:
            t.cancel()


async def main():
    global listen
    async with serve(handler, "127.0.0.1", 0, process_request=process_request, max_size=None, ping_interval=None) as s:
        listen = s.sockets[0].getsockname()[1]
        print(f"READY {listen}", flush=True)
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
