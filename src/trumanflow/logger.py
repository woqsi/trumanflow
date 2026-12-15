"""Continuous CDP network logger.

Attaches to a Chrome started with --remote-debugging-port and records every network event in every tab,
popup, iframe and worker, including targets opened later, to <raw>/network.jsonl (one JSON object per line,
flushed per line). Response bodies are fetched on every loadingFinished, POST bodies when not inline.

Line format: {"t": <epoch s>, "ts": <ISO local>, "kind": "event"|"body"|"postData"|"log",
              "sid": <CDP sessionId or null>, "method": ..., "params": {...}}
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import time

import websockets

from .cdp import AUTO_ATTACH, PRE_RESUME_WAIT, browser_ws_url

# Large buffers so big responses (PDFs, images) are not evicted before we ask for them.
NETWORK_ENABLE = {
    "maxTotalBufferSize": 512 * 1024 * 1024,
    "maxResourceBufferSize": 128 * 1024 * 1024,
    "maxPostDataSize": 64 * 1024 * 1024,
}


def _now():
    t = time.time()
    return t, dt.datetime.fromtimestamp(t).astimezone().isoformat(timespec="milliseconds")


class Writer:
    def __init__(self, path: str):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.f = os.fdopen(fd, "a", buffering=1, encoding="utf-8")
        self.count = 0

    def write(self, kind, method=None, params=None, sid=None, **extra):
        t, ts = _now()
        rec = {"t": t, "ts": ts, "kind": kind, "sid": sid, "method": method, "params": params}
        rec.update(extra)
        self.f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
        self.count += 1

    def close(self):
        self.f.flush()
        os.fsync(self.f.fileno())
        self.f.close()


class Logger:
    def __init__(self, port: int, raw_dir: str, writer: Writer):
        self.port = port
        self.raw = raw_dir
        self.w = writer
        self.ws = None
        self.next_id = 0
        self.pending: dict[int, asyncio.Future] = {}
        self.sessions: dict[str, dict] = {}
        self.stopping = False
        self.ready = asyncio.Event()
        self.tasks: set[asyncio.Task] = set()

    # ---- CDP plumbing ----------------------------------------------------
    async def send(self, method, params=None, sid=None, timeout=30):
        self.next_id += 1
        mid = self.next_id
        msg = {"id": mid, "method": method, "params": params or {}}
        if sid:
            msg["sessionId"] = sid
        fut = asyncio.get_running_loop().create_future()
        self.pending[mid] = fut
        await self.ws.send(json.dumps(msg))
        try:
            return await asyncio.wait_for(fut, timeout)
        finally:
            self.pending.pop(mid, None)

    async def post(self, method, params=None, sid=None):
        """Write a command and return the future of its reply without waiting for it (see CDP.post)."""
        self.next_id += 1
        mid = self.next_id
        msg = {"id": mid, "method": method, "params": params or {}}
        if sid:
            msg["sessionId"] = sid
        fut = asyncio.get_running_loop().create_future()
        self.pending[mid] = fut
        fut.add_done_callback(lambda _f: self.pending.pop(mid, None))
        try:
            await self.ws.send(json.dumps(msg))
        except BaseException:
            fut.cancel()  # nothing will ever answer or await it
            raise
        return fut

    def spawn(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self._task_done)

    def _task_done(self, task):
        self.tasks.discard(task)
        if not task.cancelled() and task.exception():
            self.w.write("log", "task_error", {"error": repr(task.exception())})

    # ---- setup -------------------------------------------------------------
    async def setup_browser(self):
        await self.send("Target.setDiscoverTargets", {"discover": True})
        try:
            await self.send("Browser.setDownloadBehavior", {
                "behavior": "allow", "downloadPath": os.path.join(self.raw, "downloads"), "eventsEnabled": True})
        except Exception as e:  # noqa: BLE001
            self.w.write("log", "download_behavior_failed", {"error": repr(e)})
        await self.send("Target.setAutoAttach", AUTO_ATTACH)

    async def setup_session(self, sid, info):
        ttype = info.get("type")
        net = page = attach = None
        try:
            # Every command is written before the target runs, so Chrome applies it first; replies are collected after.
            # A noopener popup only answers Network.enable and Page.enable once it runs.
            net = await self.post("Network.enable", NETWORK_ENABLE, sid)
            if ttype in ("page", "iframe", "browser_ui"):
                page = await self.post("Page.enable", {}, sid)
            attach = await self.post("Target.setAutoAttach", AUTO_ATTACH, sid)  # OOPIFs, dedicated workers
            await asyncio.wait([attach], timeout=PRE_RESUME_WAIT)  # answered at once today; never wait long
        except Exception as e:  # noqa: BLE001
            self.w.write("log", "setup_session_failed", {"error": repr(e), "type": ttype}, sid)
        finally:
            try:
                await self.send("Runtime.runIfWaitingForDebugger", {}, sid)
            except Exception:  # noqa: BLE001
                pass
        for name, f in (("network_enable_failed", net), ("setup_session_failed", page), ("setup_session_failed", attach)):
            if f is None:
                continue
            try:
                await asyncio.wait_for(f, 30)
            except Exception as e:  # noqa: BLE001
                self.w.write("log", name, {"error": repr(e), "type": ttype}, sid)

    # ---- extra fetches -----------------------------------------------------
    async def fetch_body(self, sid, rid):
        try:
            r = await self.send("Network.getResponseBody", {"requestId": rid}, sid)
            self.w.write("body", "Network.getResponseBody", None, sid, requestId=rid,
                         body=r.get("body", ""), base64Encoded=r.get("base64Encoded", False))
        except Exception as e:  # noqa: BLE001
            self.w.write("body", "Network.getResponseBody", None, sid, requestId=rid, error=str(e))

    async def fetch_post(self, sid, rid):
        try:
            r = await self.send("Network.getRequestPostData", {"requestId": rid}, sid)
            self.w.write("postData", "Network.getRequestPostData", None, sid, requestId=rid,
                         postData=r.get("postData", ""), base64Encoded=r.get("base64Encoded", False))
        except Exception as e:  # noqa: BLE001
            self.w.write("postData", "Network.getRequestPostData", None, sid, requestId=rid, error=str(e))

    # ---- event dispatch ----------------------------------------------------
    def on_event(self, msg):
        method = msg.get("method", "")
        params = msg.get("params", {})
        sid = msg.get("sessionId")
        self.w.write("event", method, params, sid)
        if method == "Target.attachedToTarget":
            child = params["sessionId"]
            self.sessions[child] = params.get("targetInfo", {})
            self.spawn(self.setup_session(child, params.get("targetInfo", {})))
        elif method == "Target.detachedFromTarget":
            self.sessions.pop(params.get("sessionId"), None)
        elif method == "Network.requestWillBeSent":
            req = params.get("request", {})
            if req.get("hasPostData") and "postData" not in req:
                self.spawn(self.fetch_post(sid, params["requestId"]))
        elif method == "Network.loadingFinished":
            self.spawn(self.fetch_body(sid, params["requestId"]))

    async def reader(self):
        async for raw in self.ws:
            msg = json.loads(raw)
            if "id" in msg:
                fut = self.pending.get(msg["id"])
                if fut and not fut.done():
                    if "error" in msg:
                        fut.set_exception(RuntimeError(json.dumps(msg["error"])))
                    else:
                        fut.set_result(msg.get("result", {}))
            else:
                self.on_event(msg)

    # ---- main loop with reconnect ------------------------------------------
    async def run(self):
        attempt = 0
        while not self.stopping:
            try:
                url = browser_ws_url(self.port)
            except Exception as e:  # noqa: BLE001
                attempt += 1
                if attempt == 1 or attempt % 20 == 0:
                    self.w.write("log", "browser_unreachable", {"error": repr(e), "attempt": attempt})
                if attempt > 60:  # ~30 s without a browser: Chrome has exited
                    self.w.write("log", "giving_up", {"reason": "browser gone"})
                    return
                await asyncio.sleep(0.5)
                continue
            try:
                async with websockets.connect(url, max_size=None, ping_interval=None,
                                              open_timeout=10, close_timeout=2) as ws:
                    self.ws = ws
                    self.sessions.clear()
                    self.w.write("log", "connected", {"url": url, "attempt": attempt})
                    reader = asyncio.create_task(self.reader())
                    await self.setup_browser()
                    self.ready.set()
                    attempt = 0
                    await reader
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                self.w.write("log", "disconnected", {"error": repr(e)})
            finally:
                for fut in self.pending.values():
                    if not fut.done():
                        fut.set_exception(RuntimeError("connection lost"))
                self.pending.clear()
            if not self.stopping:
                attempt += 1
                await asyncio.sleep(0.5)

    async def drain(self, timeout: float = 5):
        """Give in-flight body fetches a moment to land."""
        if self.tasks:
            await asyncio.wait(list(self.tasks), timeout=timeout)


async def run_logger(port: int, raw_dir: str, stop: asyncio.Event, ready: asyncio.Event | None = None) -> int:
    """Log until `stop` is set or the browser goes away. Returns the number of lines written."""
    os.makedirs(os.path.join(raw_dir, "downloads"), exist_ok=True)
    writer = Writer(os.path.join(raw_dir, "network.jsonl"))
    lg = Logger(port, raw_dir, writer)
    writer.write("log", "start", {"pid": os.getpid(), "port": port})
    task = asyncio.create_task(lg.run())
    if ready is not None:
        async def _relay():
            await lg.ready.wait()
            ready.set()
        asyncio.create_task(_relay())
    stopper = asyncio.create_task(stop.wait())
    try:
        await asyncio.wait({task, stopper}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        await lg.drain()
        lg.stopping = True
        task.cancel()
        stopper.cancel()
        await asyncio.gather(task, stopper, return_exceptions=True)
        writer.write("log", "stop", {"lines": writer.count})
        writer.close()
    return writer.count
