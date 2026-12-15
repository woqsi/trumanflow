"""Browser replay: answer every request a Chrome makes from the tape, through CDP `Fetch` interception.

No proxy and no certificates: real URLs, real cookies, every tab, popup, iframe and worker. Works on a Chrome
trumanflow starts, or on the agent's own Chrome (attach by debugging port). Requests that are not on the
tape get a 404 "not in replay" and never reach the network, unless passthrough is on.

Interception happens at two levels:
* on every target (tab, popup, iframe, worker), attached and paused before its first request;
* on the browser itself, as a safety net. It catches what no page target sees first: targets an agent
  creates over CDP (`Target.createTarget`, new browser contexts), service-worker and shared-worker scripts.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re

from .cdp import AUTO_ATTACH, CDP, PRE_RESUME_WAIT, browser_ws_url
from .tape import Response, Tape, b64, not_in_replay, preflight_ok
from .values import effective_method

# When trumanflow starts Chrome itself, two locks back up interception, so nothing the page or the agent does
# can reach any host, recorded or not, including localhost and IP literals (a dev server still running):
# * DNS is off for every name, localhost included;
# * every connection goes to a dead proxy: a port trumanflow opens for the run and that drops whatever connects.
#   `<-loopback>` takes away Chrome's built-in bypass for localhost, so loopback goes there too. This is what
#   stops WebSockets, preconnects and WebRTC over TCP, which Fetch interception never sees.
# Requests answered from the tape never reach the network, so neither lock changes what the page gets.
# --test-type hides Chrome's "unsupported command-line flag" bar, which would otherwise take 56 px off the
# viewport and change the page layout from the recording's.
OFFLINE_FLAGS = ["--host-resolver-rules=MAP * ~NOTFOUND", "--test-type"]


def offline_flags(dead_proxy_port: int) -> list[str]:
    return OFFLINE_FLAGS + [f"--proxy-server=http://127.0.0.1:{dead_proxy_port}", "--proxy-bypass-list=<-loopback>"]


class DeadProxy:
    """A port that accepts connections and closes them at once: where the replay Chrome's proxy points."""

    def __init__(self):
        import socket
        import threading
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            c.close()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

# Profile preferences for a Chrome that trumanflow starts for replay. They close the two leaks that Fetch
# interception cannot see: speculation-rules prefetch (made by the browser's prefetch service) and WebRTC
# STUN/TURN over UDP. Neither changes what a page loads from the tape.
REPLAY_PREFS = {
    "net": {"network_prediction_options": 2},  # never preload or prefetch pages
    "webrtc": {"ip_handling_policy": "disable_non_proxied_udp", "multiple_routes_enabled": False,
               "nonproxied_udp_enabled": False},
}

NO_FETCH_DOMAIN = -32601  # "'Fetch.enable' wasn't found": the target has no network stack of its own


def write_replay_prefs(profile_dir: str):
    """Write REPLAY_PREFS into a fresh profile before Chrome starts."""
    d = os.path.join(profile_dir, "Default")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "Preferences"), "w", encoding="utf-8") as f:
        json.dump(REPLAY_PREFS, f)


def _cdp_error_code(e: Exception) -> int | None:
    try:
        return json.loads(str(e)).get("code")
    except (ValueError, AttributeError):
        return None


def _cancelled(e: Exception) -> bool:
    """Chrome's answer when a paused request no longer exists: the page cancelled it."""
    return "Invalid InterceptionId" in str(e)


def _valid_header(name: str, value: str) -> bool:
    return bool(name) and all(33 <= ord(c) <= 126 and c != ":" for c in name) and not any(c in value for c in "\r\n\0")


class BrowserReplay:
    def __init__(self, tape: Tape, port: int, passthrough: bool = False, log=None):
        self.tape = tape
        self.port = port
        self.passthrough = passthrough
        self.log = log
        self.cdp: CDP | None = None
        self.tasks: set[asyncio.Task] = set()
        self.errors: list[dict] = []  # {url, error, severity}
        self.websockets: list[str] = []
        self.stopping = False
        fault = os.environ.get("TRUMANFLOW_FAULT_URL")  # test-only: make the handler fail for matching URLs
        self.fault = re.compile(fault) if fault else None

    def error(self, msg: str, url: str | None = None, severity: str = "error"):
        """severity "error": the agent got a 502 or a target wasn't intercepted, so the run can't be trusted.
        "warning": the agent got the recorded answer with a part Chrome refused left out."""
        if self.stopping:  # targets still attaching while the connection closes are not replay errors
            return
        self.errors.append({"url": self.tape.safe_url(url) if url else None, "error": msg, "severity": severity})
        if self.log:
            self.log(f"replay {severity}: {msg}")

    def _spawn(self, coro):
        t = asyncio.create_task(coro)
        self.tasks.add(t)
        t.add_done_callback(self._done)

    def _done(self, t):
        self.tasks.discard(t)
        if not t.cancelled() and t.exception():
            self.error(f"internal: {t.exception()!r}")

    async def start(self):
        self.cdp = await CDP.connect(browser_ws_url(self.port), self._on_event)
        # The browser-level net: anything a page target does not intercept first is paused here.
        await self.cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        await self.cdp.send("Target.setAutoAttach", AUTO_ATTACH)

    def connection_lost(self) -> bool:
        """The browser-level CDP connection dropped (Chrome died or closed it) before trumanflow stopped the replay."""
        reader = getattr(self.cdp, "_reader", None) if self.cdp else None
        return bool(reader is not None and reader.done() and not self.stopping)

    async def stop(self):
        self.stopping = True
        if self.tasks:
            await asyncio.wait(list(self.tasks), timeout=3)
        if self.cdp:
            await self.cdp.close()

    def _on_event(self, method: str, params: dict, sid: str | None):
        if method == "Target.attachedToTarget":
            self._spawn(self._setup(params["sessionId"], params.get("targetInfo", {})))
        elif method == "Fetch.requestPaused":
            self._spawn(self._handle(sid, params))
        elif method == "Network.webSocketCreated":
            u = params.get("url", "")
            if u and u not in self.websockets:
                self.websockets.append(u)

    async def _setup(self, sid: str, info: dict):
        c = self.cdp
        ttype = info.get("type", "?")
        fetch = net = cache = attach = None
        try:
            # Every command is written before the target runs, so Chrome applies it first; replies are collected after.
            fetch = await c.post("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}, sid)
            net = await c.post("Network.enable", {"maxTotalBufferSize": 1024 * 1024}, sid)
            cache = await c.post("Network.setCacheDisabled", {"cacheDisabled": True}, sid)
            # No setBypassServiceWorker: with it, Chrome fetches a service worker's script outside Fetch
            # interception, straight from the network. Without it the script is answered from the tape like
            # everything else, and a worker that does start has its requests intercepted on its own target.
            attach = await c.post("Target.setAutoAttach", AUTO_ATTACH, sid)
            await asyncio.wait([fetch, attach], timeout=PRE_RESUME_WAIT)  # answered at once today; never wait long
        except Exception as e:  # noqa: BLE001
            self.error(f"could not set up a {ttype} target: {e}", severity="warning")
        finally:
            try:
                await c.send("Runtime.runIfWaitingForDebugger", {}, sid)
            except Exception:  # noqa: BLE001
                pass
        for f, what in ((fetch, "intercept"), (attach, "set up"), (net, None), (cache, None)):
            if f is None:
                continue
            try:
                await asyncio.wait_for(f, 30)
            except Exception as e:  # noqa: BLE001
                if what == "intercept" and _cdp_error_code(e) != NO_FETCH_DOMAIN:
                    self.error(f"could not intercept a {ttype} target ({e}); the browser-level net still covers it",
                               severity="warning")
                elif what == "set up":
                    self.error(f"could not set up a {ttype} target: {e}", severity="warning")
                # Network.*: targets without a Network domain

    async def _handle(self, sid: str | None, p: dict):
        """Answer one paused request. Never leaves it paused: on any failure the page gets a 502 that says so."""
        c = self.cdp
        rid = p["requestId"]
        req = p.get("request", {})
        url, method = req.get("url", ""), req.get("method", "GET")
        try:
            if not url.startswith(("http://", "https://")):
                await c.send("Fetch.continueRequest", {"requestId": rid}, sid)
                return
            if self.fault and self.fault.search(url):
                raise RuntimeError("fault injected by TRUMANFLOW_FAULT_URL")
            body = req.get("postData")
            if body is None and req.get("postDataEntries"):
                try:
                    body = b"".join(base64.b64decode(x.get("bytes", "")) for x in req["postDataEntries"]).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    body = ""
            if body is None and method not in ("GET", "HEAD", "OPTIONS") and not req.get("hasPostData"):
                body = ""  # a write with no body is compared as an empty body, not skipped (QA r5 item 7)
            headers = req.get("headers", {})
            mime = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
            resp = self.tape.match(effective_method(method, headers), url, body if method not in ("GET", "HEAD") else None,
                                   mime,
                                   p.get("resourceType"), via="browser")
            if resp is None and method == "OPTIONS":
                resp = preflight_ok(headers)
            if resp is None:
                if self.passthrough:
                    await c.send("Fetch.continueRequest", {"requestId": rid}, sid)
                    return
                resp = not_in_replay(method, url)
            if self.log:
                note = {-1: "  (not in replay)", -2: "  (background, not on the tape)"}.get(resp.entry_index, "")
                self.log(f"{resp.status} {method} {self.tape.safe_url(url)[:110]}{note}")
            if resp.latency:
                await asyncio.sleep(resp.latency)
        except Exception as e:  # noqa: BLE001
            self.error(f"{method}: {e}", url)
            await self._fail_safe(sid, rid, method, url, str(e))
            return
        await self._fulfill(sid, rid, resp, method, url)

    async def _fulfill(self, sid, rid, resp: Response, method: str, url: str):
        c = self.cdp
        headers = [{"name": n, "value": v} for n, v in resp.headers]
        params = {"requestId": rid, "responseCode": resp.status, "responseHeaders": headers, "body": b64(resp.body)}
        if resp.status_text:
            params["responsePhrase"] = resp.status_text
        try:
            await c.send("Fetch.fulfillRequest", params, sid)
            return
        except Exception as first:  # noqa: BLE001
            if _cancelled(first):
                # The page dropped the request before its answer was sent (it navigated or aborted, typically while
                # --latency recorded held the answer back). Nothing reached the network and nobody got a 502.
                self.error(f"{method}: the page cancelled the request before it was answered", url, "warning")
                return
            # Chrome rejects some recorded phrases and headers. Retry without the phrase and without any header
            # Chrome would refuse; say so, because the agent now sees a slightly different response.
            params.pop("responsePhrase", None)
            params["responseHeaders"] = [h for h in headers if _valid_header(h["name"], h["value"])]
            try:
                await c.send("Fetch.fulfillRequest", params, sid)
                dropped = len(headers) - len(params["responseHeaders"])
                self.error(f"{method}: Chrome refused the recorded response ({first}); replayed without its status "
                           f"text" + (f" and {dropped} invalid header(s)" if dropped else ""), url, "warning")
                return
            except Exception as second:  # noqa: BLE001
                self.error(f"{method}: could not replay the recorded response ({second})", url)
                await self._fail_safe(sid, rid, method, url, str(second))

    async def _fail_safe(self, sid, rid, method: str, url: str, why: str):
        """Answer with a 502 that names the problem. Never let the request go to the network."""
        msg = f"trumanflow: replay error for {method} {self.tape.safe_url(url)}: {why}\n".encode()
        try:
            await self.cdp.send("Fetch.fulfillRequest", {
                "requestId": rid, "responseCode": 502, "body": b64(msg),
                "responseHeaders": [{"name": "Content-Type", "value": "text/plain; charset=utf-8"},
                                    {"name": "X-Trumanflow", "value": "replay-error"}]}, sid)
        except Exception:  # noqa: BLE001
            try:
                await self.cdp.send("Fetch.failRequest", {"requestId": rid, "errorReason": "Failed"}, sid)
            except Exception:  # noqa: BLE001  (the request or its target is already gone)
                pass
