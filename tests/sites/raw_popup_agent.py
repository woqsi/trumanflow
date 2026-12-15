"""QA 0.1.1 agent (woqsi/ops#172): a raw DevTools Protocol agent that opens a popup with a real mouse click and reads
it. It never auto-attaches and never resumes a target, so only trumanflow decides when a new popup runs.

    python raw_popup_agent.py MODE OUT [WAIT_S] [IDLE_S]

MODE is the control it clicks (see pw_popup_agent.py). CDP URL: QA_AGENT_CDP_URL, else TRUMANFLOW_CDP_URL; the page:
TRUMANFLOW_START_URL. WAIT_S (default 10) is how long it waits for the popup's #helptext; IDLE_S (default 0) is how long
it stays connected afterwards. Writes {"popup": text or null, "ms": click to text, "error": ...} to OUT.
"""

import asyncio
import json
import os
import sys
import time
import urllib.request

import websockets

SELECTORS = {"link": "#help", "opener": "#help-opener", "noreferrer": "#help-noref", "script": "#helpjs",
             "script-noopener": "#helpjs-noopener"}
mode, out = sys.argv[1], sys.argv[2]
wait_s = float(sys.argv[3]) if len(sys.argv) > 3 else 10
idle_s = float(sys.argv[4]) if len(sys.argv) > 4 else 0
cdp_url = os.environ.get("QA_AGENT_CDP_URL") or os.environ["TRUMANFLOW_CDP_URL"]


class C:
    def __init__(self, ws):
        self.ws, self.n, self.pending = ws, 0, {}

    async def read(self):
        async for raw in self.ws:
            m = json.loads(raw)
            f = self.pending.pop(m.get("id"), None)
            if f and not f.done():
                f.set_result(m)

    async def send(self, method, params=None, sid=None, timeout=10):
        self.n += 1
        msg = {"id": self.n, "method": method, "params": params or {}}
        if sid:
            msg["sessionId"] = sid
        f = asyncio.get_running_loop().create_future()
        self.pending[self.n] = f
        await self.ws.send(json.dumps(msg))
        r = await asyncio.wait_for(f, timeout)
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error']}")
        return r.get("result", {})

    async def eval(self, sid, js, timeout=10):
        r = await self.send("Runtime.evaluate", {"expression": js, "returnByValue": True}, sid, timeout)
        return r.get("result", {}).get("value")


async def main():
    seen = {"mode": mode, "popup": None, "ms": None, "error": None}
    with urllib.request.urlopen(cdp_url + "/json/version", timeout=5) as r:
        ws_url = json.load(r)["webSocketDebuggerUrl"]
    async with websockets.connect(ws_url, max_size=None, ping_interval=None) as ws:
        c = C(ws)
        reader = asyncio.create_task(c.read())
        try:
            tid = (await c.send("Target.createTarget", {"url": "about:blank"}))["targetId"]
            sid = (await c.send("Target.attachToTarget", {"targetId": tid, "flatten": True}))["sessionId"]
            await c.send("Page.navigate", {"url": os.environ["TRUMANFLOW_START_URL"]}, sid)
            for _ in range(100):
                if await c.eval(sid, f"document.readyState === 'complete' && !!document.querySelector('{SELECTORS[mode]}')"):
                    break
                await asyncio.sleep(0.1)
            before = {t["targetId"] for t in (await c.send("Target.getTargets"))["targetInfos"]}
            x, y = await c.eval(sid, f"(() => {{ const r = document.querySelector('{SELECTORS[mode]}')"
                                     ".getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()")
            t0 = time.time()
            for kind in ("mousePressed", "mouseReleased"):
                await c.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left",
                                                          "clickCount": 1}, sid)
            psid = None
            while time.time() - t0 < wait_s and seen["popup"] is None:
                if psid is None:
                    new = [t for t in (await c.send("Target.getTargets"))["targetInfos"]
                           if t["type"] == "page" and t["targetId"] not in before]
                    if new:
                        psid = (await c.send("Target.attachToTarget", {"targetId": new[0]["targetId"],
                                                                       "flatten": True}))["sessionId"]
                if psid is not None:
                    try:
                        seen["popup"] = await c.eval(psid, "document.querySelector('#helptext')?.textContent ?? null", 1)
                    except Exception:  # noqa: BLE001  (a paused or navigating popup)
                        pass
                if seen["popup"] is None:
                    await asyncio.sleep(0.05)
            seen["ms"] = round((time.time() - t0) * 1000)
            if seen["popup"] is None:
                seen["error"] = f"no #helptext in a new page within {wait_s}s (popup target found: {psid is not None})"
            await asyncio.sleep(idle_s)
        except Exception as e:  # noqa: BLE001
            seen["error"] = f"{type(e).__name__}: {e}"[:300]
        finally:
            reader.cancel()
    with open(out, "w") as f:
        json.dump(seen, f)


asyncio.run(main())
