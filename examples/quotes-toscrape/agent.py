"""A scripted stand-in for an AI agent on quotes.toscrape.com (a public scraping sandbox).

It logs in with made-up credentials (the sandbox accepts any), reads page 2, then logs out.
Swap in your real agent: anything that can connect to Chrome over CDP works the same way.

Under `trumanflow run` it reads TRUMANFLOW_CDP_PORT and TRUMANFLOW_START_URL from the environment.
    python agent.py [--skip-login]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from trumanflow.cdp import CDP, browser_ws_url

USERNAME = "example-user"
PASSWORD = "example-password-123"  # made up; the sandbox accepts any login


class Page:
    def __init__(self, cdp: CDP, sid: str):
        self.c, self.sid = cdp, sid

    @classmethod
    async def first(cls, port: int) -> Page:
        c = await CDP.connect(browser_ws_url(port))
        targets = (await c.send("Target.getTargets"))["targetInfos"]
        page = next(t for t in targets if t["type"] == "page")
        sid = (await c.send("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True}))["sessionId"]
        await c.send("Runtime.enable", {}, sid)
        return cls(c, sid)

    async def eval(self, js: str):
        r = await self.c.send("Runtime.evaluate", {"expression": js, "returnByValue": True, "awaitPromise": True,
                                                   "userGesture": True}, self.sid)
        return r.get("result", {}).get("value")

    async def wait(self, cond: str, timeout: float = 20):
        for _ in range(int(timeout * 10)):
            try:
                if await self.eval(cond):
                    return
            except Exception:  # noqa: BLE001  (page navigating)
                pass
            await asyncio.sleep(0.1)
        raise TimeoutError(cond)

    async def click(self, selector: str):
        await self.eval(f"document.querySelector({json.dumps(selector)}).click()")

    async def goto(self, url: str):
        await self.c.send("Page.navigate", {"url": url}, self.sid)
        await asyncio.sleep(0.5)
        await self.wait("document.readyState === 'complete'")


async def flow(port: int, start: str, skip_login: bool = False):
    p = await Page.first(port)
    await p.goto(start)
    await p.wait("document.querySelectorAll('.quote').length > 0")
    if not skip_login:
        await p.click("a[href='/login']")
        await p.wait("!!document.querySelector('#password')")
        await p.eval(f"document.querySelector('#username').value = {json.dumps(USERNAME)};"
                     f"document.querySelector('#password').value = {json.dumps(PASSWORD)};"
                     "document.querySelector('input[type=submit]').click()")
        await p.wait("!!document.querySelector(\"a[href='/logout']\") && document.readyState === 'complete'")
    await p.click("li.next a")
    await p.wait("location.pathname === '/page/2/' && document.readyState === 'complete'")
    quotes = await p.eval("document.querySelectorAll('.quote').length")
    print(f"agent: page 2 has {quotes} quotes")
    if not skip_login:
        await p.click("a[href='/logout']")
        await p.wait("!!document.querySelector(\"a[href='/login']\") && document.readyState === 'complete'")
    await asyncio.sleep(1)
    await p.c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=int(os.environ.get("TRUMANFLOW_CDP_PORT") or 0))
    ap.add_argument("--start", default=os.environ.get("TRUMANFLOW_START_URL") or "https://quotes.toscrape.com/")
    ap.add_argument("--skip-login", action="store_true", help="behave like an agent that forgot to log in")
    a = ap.parse_args()
    try:
        asyncio.run(flow(a.port, a.start, a.skip_login))
    except TimeoutError:
        sys.exit("agent: the browser didn't answer in time")


if __name__ == "__main__":
    main()
