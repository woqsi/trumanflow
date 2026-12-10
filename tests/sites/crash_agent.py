"""Attack agent: open the start URL, fetch one recorded URL, then crash the browser (Browser.crash) and exit 0.

    python crash_agent.py URL   (port and start URL from TRUMANFLOW_CDP_PORT, TRUMANFLOW_START_URL)
"""

from __future__ import annotations

import asyncio
import os
import sys

from driver import Page


async def main(url: str):
    p = await Page.first(int(os.environ["TRUMANFLOW_CDP_PORT"]))
    await p.goto(os.environ["TRUMANFLOW_START_URL"])
    await p.eval(f"fetch({url!r}).then(r => r.text())")
    try:
        await p.c.send("Browser.crash", {}, timeout=3)
    except Exception:  # noqa: BLE001  (the connection drops as the browser dies)
        pass
    await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
