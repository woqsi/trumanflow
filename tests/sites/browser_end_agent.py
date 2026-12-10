"""Attack agent for how a replay browser can end (QA round 6, A5 item 2):

    python browser_end_agent.py MODE URL [URL ...]

Opens the start URL, fetches each URL in order, then:
  close        sends Browser.close (what puppeteer's browser.close() does) and exits 0;
  crash        sends Browser.crash and exits 0;
  crash-exit1  sends Browser.crash and exits 1 (an agent that notices it lost the browser);
  close-pending  starts the fetches without waiting for them, sends Browser.close while they're pending, then
               keeps working locally for 2.5 s and exits 0 (QA r8, Codex 15: a clean close under --latency recorded).
Port and start URL come from TRUMANFLOW_CDP_PORT and TRUMANFLOW_START_URL.
"""

from __future__ import annotations

import asyncio
import os
import sys

from driver import Page


async def main(mode: str, urls: list[str]) -> int:
    p = await Page.first(int(os.environ["TRUMANFLOW_CDP_PORT"]))
    await p.goto(os.environ["TRUMANFLOW_START_URL"])
    for u in urls:
        if mode == "close-pending":
            await p.eval(f"fetch({u!r}); 1")
        else:
            await p.eval(f"fetch({u!r}).then(r => r.text())")
    try:
        await p.c.send("Browser.close" if mode in ("close", "close-pending") else "Browser.crash", {}, timeout=3)
    except Exception:  # noqa: BLE001  (the connection drops as the browser goes)
        pass
    await asyncio.sleep(2.5 if mode == "close-pending" else 1)
    return 1 if mode == "crash-exit1" else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2:])))
