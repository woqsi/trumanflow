"""The scripted person who walks the leaky site (tests/sites/leaky.py) while it is recorded."""

from __future__ import annotations

import asyncio
import json

from driver import Page
from leaky import PW, S


async def human(port: int, base: str):
    p = await Page.first(port)
    await p.goto(base + "/")
    await p.wait("window.done === true", 20)
    # a JSON login that echoes the password back JSON-escaped
    await p.eval(f"fetch('/api/login-json', {{method: 'POST', headers: {{'Content-Type': 'application/json'}}, "
                 f"body: JSON.stringify({{username: 'jane-qa', password: {json.dumps(PW)}}})}}).then(r => r.text())")
    # the HTML form login: urlencoded POST -> 302 with Set-Cookie -> /account
    await p.eval(f"document.querySelector('input[name=username]').value = 'jane-qa';"
                 f"document.querySelector('input[name=password]').value = {json.dumps(PW)};"
                 "document.querySelector('#go').click()")
    # wait for /account to finish loading, not just for the URL to change: the URL changes when the page starts
    # to arrive, and leaving before the rest arrives cancels it, so its echoed password never reaches the tape
    # (Linux CI, 0.1.0)
    await p.wait("location.pathname === '/account' && document.readyState === 'complete' && "
                 "typeof echo === 'string'")
    await p.goto(f"{base}/reset/{S['path_token']}")
    await p.goto(f"{base}/oauth/cb#access_token={S['frag_token']}&token_type=bearer")
    await asyncio.sleep(0.5)
    await p.close()
