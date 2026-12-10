"""Scripted people and agents for the contract site. The same function records the human (variant "human")
and plays each agent variant under `trumanflow run`. Each returns what the page saw, for fidelity checks.

    python tests/sites/flows.py FLOW VARIANT --out seen.json   (port from TRUMANFLOW_CDP_PORT, site from SITE_BASE)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os

from driver import Page

SET_Q = ("(() => { const q = document.getElementById('q'); q.value = %s;"
         " q.dispatchEvent(new Event('input', {bubbles: true})); return 1; })()")


async def _leave(p: Page, base: str):
    await p.goto(base + "/bye", settle=1.0)
    await asyncio.sleep(1.0)


async def beacon(p, base, v):
    await p.goto(base + "/beacon")
    await p.wait("window.ready === true && window.log.length > 0")
    await asyncio.sleep(0.5)
    seen = await p.eval("window.log")
    await _leave(p, base)
    return seen


async def auto(p, base, v):
    """Variants: type (one input event per key), fill (one event), typo (l la lap lapx lap lapt lapto laptop)."""
    await p.goto(base + "/auto")
    await p.wait("window.ready === true")
    await p.eval("document.getElementById('q').focus(); 1")
    mode = v.split("-")[-1]
    if mode == "insert":  # AC 43: one CDP Input.insertText per character, no debounce (what Puppeteer's type() sends)
        await p.type("laptop", delay=0.0)
    elif mode == "fill":
        await p.eval(SET_Q % json.dumps("laptop"))
    else:
        seq = ["l", "la", "lap", "lapx", "lap", "lapt", "lapto", "laptop"] if mode == "typo" else \
              ["l", "la", "lap", "lapt", "lapto", "laptop"]
        for val in seq:
            await p.eval(SET_Q % json.dumps(val))
            await asyncio.sleep(0.15)
    await asyncio.sleep(3.0 if v.startswith("human") else 1.2)
    seen = await p.eval("document.getElementById('s').textContent")
    await _leave(p, base)
    return seen


async def listing(p, base, v):
    """human: page 1, then (2.5 s later, so not a chain) page 2, then a search. Agents: page25, term."""
    await p.goto(base + "/list?page=1")
    await asyncio.sleep(2.5)
    page = "25" if v == "page25" else "2"
    await p.goto(base + f"/list?page={page}")
    seen = {"page": await p.eval("document.title")}
    await asyncio.sleep(2.5)
    term = "tablet" if v == "term" else "laptop"
    seen["search"] = await p.eval(f"fetch('/api/search?q={term}').then(r => r.status)")
    return seen


async def gen(p, base, v):
    await p.goto(base + "/gen")
    await p.wait("window.ready === true && window.log.length > 0")
    await asyncio.sleep(0.5)
    return await p.eval("window.log")


async def oauth(p, base, v):
    await p.goto(base + "/oauth")
    await p.wait("window.ready === true && window.log.length > 0")
    return await p.eval("window.log[0].token_type")


async def pay(p, base, v):
    """human: recipient 0, slot 0, 25.00 to acct-7781. wrong-uuid, wrong-date, wrong-amount change one thing
    (wrong-amount also changes `to`, the $99,999 case)."""
    pick, slot, amount, to = 0, 0, "25.00", "acct-7781"
    if v == "wrong-uuid":
        pick = 1
    elif v == "wrong-date":
        slot = 1
    elif v == "wrong-amount":
        amount, to = "99999.00", "acct-0000"
    await p.goto(base + "/pay")
    await p.wait("window.ready === true")
    return await p.eval(f"window.pay({pick}, {slot}, {json.dumps(amount)}, {json.dumps(to)})")


async def csrf(p, base, v):
    await p.goto(base + "/csrf")
    await p.wait("window.ready === true")
    return await p.eval("window.order()")


async def seq(p, base, v):
    """human: a then b, each awaited (sequential). reversed: b then a."""
    await p.goto(base + "/seq")
    await p.wait("window.ready === true")
    first, second = ("b", "a") if v == "reversed" else ("a", "b")
    return await p.eval(f"window.seq('{first}', '{second}')")


async def concurrent(p, base, v):
    await p.goto(base + "/concurrent")
    await p.wait("window.ready === true && window.log.length > 0")
    return await p.eval("window.log")


async def latency(p, base, v):
    await p.goto(base + "/latency")
    await p.wait("window.log.includes('feed-1-done')", 15)
    await asyncio.sleep(2.5)
    return await p.eval("window.log")


async def forgot(p, base, v):
    """human and agent: open /forgot, follow the reset link. other-token: go to a different /reset/ token."""
    await p.goto(base + "/forgot")
    await p.wait("window.ready === true")
    seen = {"asset": await p.eval("window.appLoaded === true")}
    if v == "other-token":
        await p.goto(base + "/reset/rst" + "0" * 28)
    else:
        await p.eval("document.getElementById('reset').click(); 1")
        await asyncio.sleep(0.5)
        await p.wait("document.readyState === 'complete' && location.pathname.startsWith('/reset/')")
    seen["reset_title"] = await p.eval("document.title")
    return seen


async def upload(p, base, v):
    """human: field 'title'. renamed: the same value under 'subject'. changed: title has a different value."""
    await p.goto(base + "/upload")
    await p.wait("window.ready === true")
    name, val = ("subject", "Q4 report") if v == "renamed" else ("title", "Q3 report" if v == "changed" else "Q4 report")
    return await p.eval(f"window.upload({json.dumps(name)}, {json.dumps(val)})")


async def simple(path):
    async def f(p, base, v):
        await p.goto(base + path)
        await p.wait("window.ready === true")
        await asyncio.sleep(1.5)
        seen = await p.eval("window.log")
        await _leave(p, base)
        return seen
    return f


FLOWS = {"seq": seq, "beacon": beacon, "auto": auto, "listing": listing, "gen": gen, "oauth": oauth, "pay": pay,
         "csrf": csrf, "concurrent": concurrent, "latency": latency, "forgot": forgot, "upload": upload}


async def run(port: int, base: str, flow: str, variant: str = "human"):
    if flow in ("mixed", "unread", "ws"):
        fn = await simple("/" + flow)
    else:
        fn = FLOWS[flow]
    p = await Page.first(port)
    try:
        return await fn(p, base, variant)
    finally:
        await p.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("flow")
    ap.add_argument("variant", nargs="?", default="agent")
    ap.add_argument("--out")
    a = ap.parse_args()
    seen = asyncio.run(run(int(os.environ["TRUMANFLOW_CDP_PORT"]), os.environ["SITE_BASE"], a.flow, a.variant))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(seen, f)
