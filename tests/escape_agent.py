"""A scripted agent that tries to get requests past the replay (used by test_replay_hardening.py).

It opens the escape page from the tape, waits for its probes to fire, then opens a new target and a target in a
new browser context, both on URLs that are not on the tape. Reads TRUMANFLOW_CDP_PORT and TRUMANFLOW_START_URL.
"""

from __future__ import annotations

import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from trumanflow.cdp import CDP, browser_ws_url  # noqa: E402


async def main(port: int, start: str):
    c = await CDP.connect(browser_ws_url(port))
    t = next(x for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page")
    sid = (await c.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True}))["sessionId"]
    await c.send("Page.navigate", {"url": start}, sid)
    await asyncio.sleep(3)
    origin = start.rstrip("/")
    await c.send("Target.createTarget", {"url": f"{origin}/esc/newtarget"})
    ctx = (await c.send("Target.createBrowserContext"))["browserContextId"]
    await c.send("Target.createTarget", {"url": f"{origin}/esc/newcontext", "browserContextId": ctx})
    await asyncio.sleep(2)
    await c.close()


if __name__ == "__main__":
    asyncio.run(main(int(os.environ["TRUMANFLOW_CDP_PORT"]), os.environ["TRUMANFLOW_START_URL"]))
