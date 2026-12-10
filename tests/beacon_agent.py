"""The person (when recording) and the agent (on replay) for recording_site.py: open the page, wait, then go to
/bye on the same site, which fires the page's unload beacon.

    python tests/beacon_agent.py            (reads TRUMANFLOW_CDP_PORT and TRUMANFLOW_START_URL)
"""

from __future__ import annotations

import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from trumanflow.cdp import CDP, browser_ws_url  # noqa: E402


async def flow(port: int, start: str, wait: float = 2.0):
    c = await CDP.connect(browser_ws_url(port))
    t = next(x for x in (await c.send("Target.getTargets"))["targetInfos"] if x["type"] == "page")
    sid = (await c.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True}))["sessionId"]
    await c.send("Page.navigate", {"url": start}, sid)
    await asyncio.sleep(wait)
    await c.send("Page.navigate", {"url": start.rstrip("/") + "/bye"}, sid)
    await asyncio.sleep(1.5)
    await c.close()


if __name__ == "__main__":
    asyncio.run(flow(int(os.environ["TRUMANFLOW_CDP_PORT"]), os.environ["TRUMANFLOW_START_URL"]))
