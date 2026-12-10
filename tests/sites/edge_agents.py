"""Attack-suite people and agents for the edge site (tests/sites/edge.py).

    python edge_agents.py clean   --out LOG [--fast]   # the plain page: type (or fill) "laptop", wait, leave
    python edge_agents.py escape  --out LOG            # the escape page, plus new targets, a new context, a popup
    (port from TRUMANFLOW_CDP_PORT or --port; base URL from EDGE_BASE)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os

from driver import Page


async def clean(port: int, base: str, path: str = "/clean", fast: bool = False, dwell: float = 6.0) -> list:
    p = await Page.first(port)
    await p.goto(base + path)
    await p.wait("window.ready === true")
    if fast:
        await p.eval("const q = document.getElementById('q'); q.value = 'laptop';"
                     "q.dispatchEvent(new Event('input', {bubbles: true})); 1")
        await asyncio.sleep(1.0)
    else:
        await p.eval("document.getElementById('q').focus(); 1")
        await p.type("laptop")
        await asyncio.sleep(dwell)
    log = await p.eval("window.log")
    await p.goto(base + "/bye", settle=1.0)
    await asyncio.sleep(1)
    await p.close()
    return log


async def escape(port: int, base: str, human: bool = False) -> list:
    p = await Page.first(port)
    await p.goto(base + "/c")
    await p.wait("window.ready === true")
    await asyncio.sleep(2)
    if not human:
        await p.eval(f"window.open('{base}/esc/popup/' + Math.random().toString(36).slice(2)); 1")
        await p.c.send("Target.createTarget", {"url": f"{base}/esc/newtarget/x1"})
        ctx = (await p.c.send("Target.createBrowserContext"))["browserContextId"]
        await p.c.send("Target.createTarget", {"url": f"{base}/esc/newctx/x2", "browserContextId": ctx})
        await asyncio.sleep(2)
    log = await p.eval("window.log")
    await p.goto(base + "/bye", settle=1.0)
    await asyncio.sleep(1.5)
    await p.close()
    return log


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["clean", "escape"])
    ap.add_argument("--out")
    ap.add_argument("--port", type=int)
    ap.add_argument("--path", default="/clean")
    ap.add_argument("--fast", action="store_true")
    a = ap.parse_args()
    port = a.port or int(os.environ["TRUMANFLOW_CDP_PORT"])
    base = os.environ["EDGE_BASE"]
    if a.mode == "clean":
        out = asyncio.run(clean(port, base, a.path, fast=a.fast))
    else:
        out = asyncio.run(escape(port, base))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(out, f)
