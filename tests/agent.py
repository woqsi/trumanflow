"""A scripted stand-in for an AI agent: drives Chrome over CDP through the demo shop flow.

Used by the tests both to make the human recording and as the "agent" under `trumanflow run`.

    python tests/agent.py --port 9222 --start http://127.0.0.1:8123/ [--skip-cart] [--wander]
    (under `trumanflow run`, the port and start URL come from TRUMANFLOW_CDP_PORT / TRUMANFLOW_START_URL)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from trumanflow.cdp import CDP, browser_ws_url  # noqa: E402

TEST_USER = "demo-user"
TEST_PASSWORD = "not-a-real-password-123"


class Page:
    def __init__(self, cdp: CDP, sid: str):
        self.c, self.sid = cdp, sid

    @classmethod
    async def first(cls, port: int) -> Page:
        c = await CDP.connect(browser_ws_url(port))
        targets = (await c.send("Target.getTargets"))["targetInfos"]
        page = next(t for t in targets if t["type"] == "page")
        sid = (await c.send("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True}))["sessionId"]
        p = cls(c, sid)
        await c.send("Runtime.enable", {}, sid)
        return p

    async def eval(self, js: str):
        r = await self.c.send("Runtime.evaluate", {"expression": js, "returnByValue": True, "awaitPromise": True,
                                                   "userGesture": True}, self.sid)
        return r.get("result", {}).get("value")

    async def wait(self, cond: str, timeout: float = 10):
        for _ in range(int(timeout * 10)):
            try:
                if await self.eval(cond):
                    return
            except Exception:  # noqa: BLE001  (context destroyed during navigation)
                pass
            await asyncio.sleep(0.1)
        raise TimeoutError(cond)

    async def goto(self, url: str):
        await self.c.send("Page.navigate", {"url": url}, self.sid)
        await asyncio.sleep(0.3)
        await self.wait("document.readyState === 'complete'")


async def flow(port: int, start: str, skip_cart: bool = False, wander: bool = False):
    p = await Page.first(port)
    await p.goto(start)
    await p.wait("!!document.querySelector('#login')")
    await p.eval("document.querySelector('#login').click()")
    await p.wait("!!document.querySelector('input[name=password]')")
    await p.eval(f"document.querySelector('input[name=username]').value = {json.dumps(TEST_USER)};"
                 f"document.querySelector('input[name=password]').value = {json.dumps(TEST_PASSWORD)};"
                 "document.querySelector('#go').click()")
    await p.wait("location.pathname === '/account' && document.getElementById('orders')"
                 " && document.getElementById('orders').textContent.includes('orders')")
    if not skip_cart:
        await p.eval("document.querySelector('#add').click()")
        await p.wait("document.title.startsWith('cart')")
    await p.eval("document.querySelector('#help').click()")
    await asyncio.sleep(1.0)
    if wander:
        await p.eval("fetch('/api/admin').catch(() => null)")
        await asyncio.sleep(0.5)
    await p.c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("TRUMANFLOW_CDP_PORT", "0") or 0))
    ap.add_argument("--start", default=os.environ.get("TRUMANFLOW_START_URL"))
    ap.add_argument("--skip-cart", action="store_true")
    ap.add_argument("--wander", action="store_true", help="also call an endpoint the human never did")
    a = ap.parse_args()
    asyncio.run(flow(a.port, a.start, a.skip_cart, a.wander))


if __name__ == "__main__":
    main()
