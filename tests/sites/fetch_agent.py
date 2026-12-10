"""A minimal scripted agent: open the start URL, then fetch URLs from the page, each with a time limit.

    python fetch_agent.py --out results.json [--fetch URL ...] [--parallel N --fetch URL] [--limit 5]

Each result is [status, first 200 chars of body] or "TIMEOUT" / "ERR ...". Port and start URL come from
TRUMANFLOW_CDP_PORT and TRUMANFLOW_START_URL.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os

from driver import Page


async def main(a):
    p = await Page.first(int(os.environ["TRUMANFLOW_CDP_PORT"]))
    start = os.environ.get("TRUMANFLOW_START_URL")
    out = {"start": None, "fetches": []}
    if start:
        await p.c.send("Page.navigate", {"url": start}, p.sid)
        await asyncio.sleep(0.5)
        try:
            await p.wait("document.readyState === 'complete'", a.limit)
            if a.wait_text:
                try:
                    await p.wait(f"document.body && document.body.innerText.includes({json.dumps(a.wait_text)})", a.limit)
                except TimeoutError:
                    pass
            out["start"] = await p.eval("document.body ? document.body.innerText.slice(0, 200) : ''")
        except TimeoutError:
            out["start"] = "TIMEOUT"
    one = ("u => Promise.race([fetch(u).then(async r => [r.status, (await r.text()).slice(0, 200)], e => 'ERR ' + e),"
           f" new Promise(res => setTimeout(() => res('TIMEOUT'), {int(a.limit * 1000)}))])")
    for js in a.eval:
        out.setdefault("evals", []).append(await p.eval(js))
    for u in a.fetch:
        if a.parallel > 1:
            js = f"Promise.all(Array.from({{length: {a.parallel}}}, () => ({one})({json.dumps(u)})))"
            out["fetches"].append(await p.eval(js))
        else:
            out["fetches"].append(await p.eval(f"({one})({json.dumps(u)})"))
    await p.close()
    with open(a.out, "w") as f:
        json.dump(out, f)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--fetch", action="append", default=[])
    ap.add_argument("--eval", action="append", default=[], help="a JS expression to evaluate in the page (awaited)")
    ap.add_argument("--parallel", type=int, default=1)
    ap.add_argument("--limit", type=float, default=5)
    ap.add_argument("--wait-text", help="after load, wait (up to --limit) for this text in the page")
    asyncio.run(main(ap.parse_args()))
