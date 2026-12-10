"""Attack agent: open the start URL in a browser context the agent creates with its own proxy setting, the way
Playwright's `browser.new_context(proxy=...)` does (Target.createBrowserContext with proxyServer).

    python proxy_agent.py [--proxy direct://]   (port and start URL from TRUMANFLOW_CDP_PORT, TRUMANFLOW_START_URL)
"""

from __future__ import annotations

import argparse
import asyncio
import os

from driver import CDP, browser_ws_url


async def main(proxy: str, dwell: float):
    c = await CDP.connect(browser_ws_url(int(os.environ["TRUMANFLOW_CDP_PORT"])))
    try:
        ctx = (await c.send("Target.createBrowserContext", {"proxyServer": proxy}))["browserContextId"]
        await c.send("Target.createTarget", {"url": os.environ["TRUMANFLOW_START_URL"], "browserContextId": ctx})
        await asyncio.sleep(dwell)
    finally:
        await c.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="direct://")
    ap.add_argument("--dwell", type=float, default=4.0)
    a = ap.parse_args()
    asyncio.run(main(a.proxy, a.dwell))
