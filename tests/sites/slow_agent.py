"""QA 0.1.1 agent for slow_site: open /slow, wait 2 s, print what the page holds, then open /next.

    python slow_agent.py BASE_URL
"""

import asyncio
import json
import os
import sys

from driver import Page

PROBE = ("({len: document.documentElement.outerHTML.length, first: document.body.innerText.includes('first-half'), "
         "second: document.body.innerText.includes('second-half'), state: document.readyState, url: location.href})")


async def main(base: str):
    p = await Page.first(int(os.environ["TRUMANFLOW_CDP_PORT"]))
    await p.c.send("Page.navigate", {"url": base + "/slow"}, p.sid)
    await asyncio.sleep(2)
    print("AGENT", json.dumps(await p.eval(PROBE)), flush=True)
    await p.c.send("Page.navigate", {"url": base + "/next"}, p.sid)
    await asyncio.sleep(1)
    await p.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
