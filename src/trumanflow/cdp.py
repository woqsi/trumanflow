"""A small Chrome DevTools Protocol client over one browser-level WebSocket (flat sessions)."""

from __future__ import annotations

import asyncio
import json
import urllib.request
from typing import Any, Callable

import websockets

# Every target (tab, popup, out-of-process iframe, worker, service worker) is attached and paused
# until we have set it up, so its first request is never missed.
AUTO_ATTACH = {
    "autoAttach": True,
    "waitForDebuggerOnStart": True,
    "flatten": True,
    "filter": [{"type": "browser", "exclude": True}, {"type": "tab", "exclude": True}, {}],
}


# The longest a new target stays paused waiting for a reply. Chrome answers some commands to a paused target only once
# it runs (Network.enable and Page.enable on a noopener popup), so every command meant to come before the target's
# first request is written first, waited for at most this long, and its reply collected after the target runs.
PRE_RESUME_WAIT = 2.0


class CDPError(RuntimeError):
    pass


def browser_ws_url(port: int, host: str = "127.0.0.1", timeout: float = 3) -> str:
    with urllib.request.urlopen(f"http://{host}:{port}/json/version", timeout=timeout) as r:
        return json.load(r)["webSocketDebuggerUrl"]


def is_up(port: int, host: str = "127.0.0.1") -> bool:
    try:
        browser_ws_url(port, host, timeout=1)
        return True
    except Exception:  # noqa: BLE001
        return False


class CDP:
    """One connection to the browser target. `on_event(method, params, session_id)` sees every event."""

    def __init__(self, ws, on_event: Callable[[str, dict, str | None], Any] | None = None):
        self.ws = ws
        self.on_event = on_event
        self._next = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._reader: asyncio.Task | None = None

    @classmethod
    async def connect(cls, url: str, on_event=None) -> CDP:
        ws = await websockets.connect(url, max_size=None, ping_interval=None, open_timeout=10, close_timeout=2)
        c = cls(ws, on_event)
        c._reader = asyncio.create_task(c._read())
        return c

    async def _read(self):
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self._pending.get(msg["id"])
                    if fut and not fut.done():
                        if "error" in msg:
                            fut.set_exception(CDPError(json.dumps(msg["error"])))
                        else:
                            fut.set_result(msg.get("result", {}))
                elif self.on_event:
                    self.on_event(msg.get("method", ""), msg.get("params", {}), msg.get("sessionId"))
        finally:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(CDPError("connection closed"))
            self._pending.clear()

    async def send(self, method: str, params: dict | None = None, sid: str | None = None, timeout: float = 30):
        self._next += 1
        mid = self._next
        msg: dict = {"id": mid, "method": method, "params": params or {}}
        if sid:
            msg["sessionId"] = sid
        fut = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        try:
            await self.ws.send(json.dumps(msg))
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(mid, None)

    async def post(self, method: str, params: dict | None = None, sid: str | None = None) -> asyncio.Future:
        """Write a command and return the future of its reply without waiting for it. For commands a paused target
        only answers once it runs (Network.enable, Page.enable on a noopener popup): write them, resume the target,
        then wait."""
        self._next += 1
        mid = self._next
        msg: dict = {"id": mid, "method": method, "params": params or {}}
        if sid:
            msg["sessionId"] = sid
        fut = asyncio.get_running_loop().create_future()
        self._pending[mid] = fut
        fut.add_done_callback(lambda _f: self._pending.pop(mid, None))
        try:
            await self.ws.send(json.dumps(msg))
        except BaseException:
            fut.cancel()  # nothing will ever answer or await it
            raise
        return fut

    async def wait_closed(self):
        if self._reader:
            await asyncio.gather(self._reader, return_exceptions=True)

    async def close(self):
        try:
            await self.ws.close()
        except Exception:  # noqa: BLE001
            pass
        await self.wait_closed()
