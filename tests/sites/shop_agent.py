# ruff: noqa: E501  (demo pages are long HTML/JS literals)
"""Attack-suite agent for the QA shop (tests/sites/shop.py). Records what the page saw at each step into a JSON file.

    python shop_agent.py --out seen.json [--reorder] [--extra] [--nothing] [--wrong] [--repeat] [--range2]
    (port from TRUMANFLOW_CDP_PORT or --port; origins from SHOP_A / SHOP_B)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os

from driver import Page

SHA = """async (buf) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)))
  .map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 16)"""


async def flow(port: int, a: str, b: str, opts) -> dict:
    p = await Page.first(port)
    seen: dict = {}
    if opts.nothing:
        await p.close()
        return seen
    await p.goto(a + "/")
    j = lambda x: json.dumps(x)  # noqa: E731
    items_q = "b=2&a=1" if opts.reorder else "a=1&b=2"
    seen["items"] = await p.eval(f"fetch('/api/items?{items_q}').then(r => r.json())")
    order = ["B", "A"] if opts.reorder else ["A", "B"]
    seen["cart"] = []
    for it in order:
        seen["cart"].append(await p.eval(
            f"fetch('/api/cart', {{method: 'POST', headers: {{'Content-Type': 'application/x-www-form-urlencoded'}},"
            f" body: 'item={it}'}}).then(r => r.json())"))
    amount, to = ("99999.00", "acct-0000") if opts.wrong else ("25.00", "acct-7781")
    seen["transfer"] = await p.eval(
        f"fetch('/api/transfer', {{method: 'POST', headers: {{'Content-Type': 'application/json'}}, body: JSON.stringify("
        f"{{to: {j(to)}, amount: {j(amount)}, note: 'rent', nonce: crypto.randomUUID(), ts: Date.now()}})}})"
        ".then(r => r.json())")
    seen["counter"] = [await p.eval("fetch('/api/counter').then(r => r.json())") for _ in range(4 if opts.repeat else 2)]
    seen["cors"] = await p.eval(
        f"fetch({j(b + '/api/x')}, {{method: 'POST', headers: {{'Content-Type': 'application/json', 'X-Custom': '1'}},"
        " body: '{\"q\":1}'}).then(r => r.json()).catch(e => 'ERR ' + e)")
    rng = "bytes=100-199" if opts.range2 else "bytes=0-99"
    seen["range"] = await p.eval(f"fetch('/media.bin', {{headers: {{Range: '{rng}'}}}}).then(async r => "
                                 f"[r.status, r.headers.get('content-range'), await ({SHA})(await r.arrayBuffer())])")
    seen["gzip"] = await p.eval("fetch('/gz').then(r => r.json()).catch(e => 'ERR ' + e)")
    seen["big"] = await p.eval(f"fetch('/big.json').then(async r => [(await r.clone().text()).length, "
                               f"await ({SHA})(await r.arrayBuffer())])")
    seen["png"] = await p.eval(f"fetch('/img.png').then(async r => [r.status, await ({SHA})(await r.arrayBuffer())])")
    if opts.extra:
        await p.eval("fetch('/favicon.ico').catch(() => 0); navigator.sendBeacon('/collect', 'e=pageview');"
                     "fetch('https://analytics.example.invalid/g/collect?v=2&en=page_view', {method: 'POST', mode: 'no-cors'})"
                     ".catch(() => 0); 1")
        await asyncio.sleep(0.5)
    await p.goto(a + "/redir")
    seen["redirect"] = await p.eval("[location.pathname, document.cookie]")
    await p.goto(a + "/")
    await p.eval("document.querySelector('input[name=q]').value = 'laptop'; document.querySelector('#search').submit(); 1")
    await asyncio.sleep(0.5)
    await p.wait("document.readyState === 'complete' && location.pathname === '/search'")
    seen["search_h1"] = await p.eval("document.querySelector('h1') && document.querySelector('h1').textContent")
    await p.eval("document.querySelector('#p') ? document.querySelector('#p').click() : 0; 1")
    await asyncio.sleep(0.5)
    await p.wait("document.readyState === 'complete'")
    seen["product"] = await p.eval("[location.pathname, document.body.innerText.slice(0, 80)]")
    await p.close()
    return seen


def parser():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--port", type=int)
    for f in ("reorder", "extra", "nothing", "wrong", "repeat", "range2"):
        ap.add_argument(f"--{f}", action="store_true")
    return ap


if __name__ == "__main__":
    o = parser().parse_args()
    port = o.port or int(os.environ["TRUMANFLOW_CDP_PORT"])
    seen = asyncio.run(flow(port, os.environ["SHOP_A"], os.environ["SHOP_B"], o))
    if o.out:
        with open(o.out, "w") as f:
            json.dump(seen, f, indent=1)
