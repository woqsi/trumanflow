"""QA 0.1.1 agent: measure the replay Chrome's viewport on the example tape's login page, and whether a real
pointer click on Submit would land on it.

    python vp_agent.py OUT.json

Raw CDP, no Playwright. Writes {"page": {...}, "new_target": {...}} where each part has innerWidth, innerHeight,
devicePixelRatio, the Submit button's rect and the tag/type of the element at its centre (what a real click hits).
`new_target` is a tab the agent opens itself with Target.createTarget (what `browser.new_page()` does).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from driver import Page

from trumanflow.cdp import CDP, browser_ws_url

MEASURE = """(() => {
  const b = document.querySelector('input[type=submit]');
  const r = b ? b.getBoundingClientRect() : null;
  let hit = null;
  if (r) {
    b.scrollIntoView({block: 'center'});
    const q = b.getBoundingClientRect();
    const e = document.elementFromPoint(q.left + q.width / 2, q.top + q.height / 2);
    hit = e ? (e.tagName.toLowerCase() + (e.type ? '[' + e.type + ']' : '') + (e.id ? '#' + e.id : '')) : null;
  }
  return {w: innerWidth, h: innerHeight, outer: [outerWidth, outerHeight], dpr: devicePixelRatio,
          submit: r && [r.left, r.top, r.width, r.height], hit, path: location.pathname};
})()"""


async def measure(p: Page, base: str) -> dict:
    await p.goto(base + "/login", settle=0.8)
    await p.wait("document.readyState === 'complete'", 10)
    return await p.eval(MEASURE)


async def main(out: str) -> int:
    port = int(os.environ["TRUMANFLOW_CDP_PORT"])
    start = os.environ["TRUMANFLOW_START_URL"].rstrip("/")
    p = await Page.first(port)
    res = {"page": await measure(p, start)}
    c = await CDP.connect(browser_ws_url(port))
    tid = (await c.send("Target.createTarget", {"url": "about:blank"}))["targetId"]
    sid = (await c.send("Target.attachToTarget", {"targetId": tid, "flatten": True}))["sessionId"]
    await c.send("Runtime.enable", {}, sid)
    res["new_target"] = await measure(Page(c, sid), start)
    with open(out, "w") as f:
        json.dump(res, f)
    await c.close()
    await p.close()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1])))
