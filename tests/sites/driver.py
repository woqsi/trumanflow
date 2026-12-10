"""Test-only helpers for the attack suite: a tiny CDP page driver, HAR walkers and hand-made HARs.

No Playwright: the same raw CDP client trumanflow itself uses.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from trumanflow.cdp import CDP, browser_ws_url  # noqa: E402

# On macOS, launch every test Chrome through a wrapper that adds --use-mock-keychain --password-store=basic, so a
# fresh profile never pops a keychain prompt on the developer's desktop. Opt out with QA_PLAIN_CHROME=1.
_MAC_CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if sys.platform == "darwin" and not os.environ.get("TRUMANFLOW_CHROME") and not os.environ.get("QA_PLAIN_CHROME") \
        and os.path.exists(_MAC_CHROME):
    os.environ["TRUMANFLOW_CHROME"] = os.path.join(HERE, "quiet_chrome.sh")


class Page:
    def __init__(self, cdp: CDP, sid: str):
        self.c, self.sid = cdp, sid

    @classmethod
    async def first(cls, port: int) -> Page:
        c = await CDP.connect(browser_ws_url(port))
        targets = (await c.send("Target.getTargets"))["targetInfos"]
        page = next(t for t in targets if t["type"] == "page")
        sid = (await c.send("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True}))["sessionId"]
        p = cls(c, sid)
        await c.send("Runtime.enable", {}, sid)
        return p

    async def eval(self, js: str):
        r = await self.c.send("Runtime.evaluate", {"expression": js, "returnByValue": True, "awaitPromise": True,
                                                   "userGesture": True}, self.sid)
        return r.get("result", {}).get("value")

    async def wait(self, cond: str, timeout: float = 10):
        for _ in range(int(timeout * 10)):
            try:
                if await self.eval(cond):
                    return
            except Exception:  # noqa: BLE001  (context destroyed during navigation)
                pass
            await asyncio.sleep(0.1)
        raise TimeoutError(cond)

    async def goto(self, url: str, settle: float = 0.3):
        await self.c.send("Page.navigate", {"url": url}, self.sid)
        await asyncio.sleep(settle)
        await self.wait("document.readyState === 'complete'")

    async def type(self, text: str, delay: float = 0.15):
        for ch in text:
            await self.c.send("Input.insertText", {"text": ch}, self.sid)
            await asyncio.sleep(delay)

    async def close(self):
        await self.c.close()


# ---- running the CLI from this checkout's source ----------------------------------------------------------
def env(**extra) -> dict:
    e = dict(os.environ)
    e["PYTHONPATH"] = SRC + os.pathsep + HERE + os.pathsep + e.get("PYTHONPATH", "")
    e.update({k: str(v) for k, v in extra.items()})
    return e


def tf(*args, timeout: float = 240, **extra_env) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "trumanflow", *map(str, args)], env=env(**extra_env),
                          capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def agent_cmd(script: str, *args) -> list[str]:
    return [sys.executable, os.path.join(HERE, script), *map(str, args)]


def set_start_url(tape_dir: str, url: str, key_file: str | None = None):
    """Point a recorded tape at a start URL as `record --start-url` would have written it. Since A7.5 the sidecar's
    `start_url` is sealed, so the tape is resealed with its own key: `key_file`, else the attack harness's key next to
    the tape (`<tape>.key`), else TRUMANFLOW_KEY or the default key path (trumanflow's own lookup). A build without a
    seal gets the bare edit."""
    side_p, har_p = os.path.join(tape_dir, "trumanflow.json"), os.path.join(tape_dir, "tape.har")
    with open(side_p, encoding="utf-8") as f:
        meta = json.load(f)
    meta["start_url"] = url
    try:
        from trumanflow.values import find_key, seal
    except ImportError:
        seal = None
    if seal is not None and "seal" in meta:
        if key_file is None and os.path.exists(tape_dir.rstrip("/") + ".key"):
            key_file = tape_dir.rstrip("/") + ".key"
        key, why = find_key(meta.get("tape_id"), key_file)
        assert key is not None, f"set_start_url can't reseal: {why}"
        with open(har_p, encoding="utf-8") as f:
            h = json.load(f)
        seal(key, h, meta)
        with open(har_p, "w", encoding="utf-8") as f:
            json.dump(h, f)
    with open(side_p, "w", encoding="utf-8") as f:
        json.dump(meta, f)


# ---- HAR walkers ------------------------------------------------------------------------------------------
def all_strings(har: dict):
    """Yield (entry_index, where, text) for every string in a HAR, with base64 bodies decoded."""
    def walk(o, path):
        if isinstance(o, dict):
            if o.get("encoding") == "base64" and isinstance(o.get("text"), str):
                try:
                    yield path + ".text(b64)", base64.b64decode(o["text"]).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    pass
            for k, v in o.items():
                yield from walk(v, f"{path}.{k}")
        elif isinstance(o, list):
            for i, v in enumerate(o):
                yield from walk(v, f"{path}[{i}]")
        elif isinstance(o, str):
            yield path, o
    for e in har["log"]["entries"]:
        for where, s in walk(e, ""):
            yield e.get("_index"), where, s
    for p in har["log"].get("pages", []):
        for where, s in walk(p, "pages"):
            yield None, where, s


def locate(har: dict, value: str) -> list[tuple]:
    return [(i, w) for i, w, s in all_strings(har) if value in s]


def replace_everywhere(har: dict, mapping: dict[str, str]) -> dict:
    """Deep copy of a HAR with each literal replaced (base64 bodies decoded, replaced, re-encoded)."""
    har = copy.deepcopy(har)

    def fix(s: str) -> str:
        for a, b in mapping.items():
            s = s.replace(a, b)
        return s

    def walk(o):
        if isinstance(o, dict):
            if o.get("encoding") == "base64" and isinstance(o.get("text"), str):
                try:
                    raw = base64.b64decode(o["text"]).decode("utf-8")
                    o["text"] = base64.b64encode(fix(raw).encode()).decode()
                except Exception:  # noqa: BLE001
                    pass
            for k, v in list(o.items()):
                if isinstance(v, str) and not (k == "text" and o.get("encoding") == "base64"):
                    o[k] = fix(v)
                else:
                    walk(v)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                if isinstance(v, str):
                    o[i] = fix(v)
                else:
                    walk(v)
    walk(har)
    return har


# ---- hand-made HARs (no recording needed) -----------------------------------------------------------------
def entry(method="GET", url="https://shop.example.test/", status=200, body="", mime="text/html",
          req_headers=None, resp_headers=None, post=None, post_mime="application/x-www-form-urlencoded",
          rtype="Document", status_text="OK", encoding=None, **extra):
    e = {
        "_resourceType": rtype,
        "startedDateTime": "2026-12-07T00:00:00.000Z",
        "time": 1,
        "request": {"method": method, "url": url, "httpVersion": "http/1.1",
                    "headers": [{"name": k, "value": v} for k, v in (req_headers or {}).items()],
                    "queryString": [], "cookies": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": status, "statusText": status_text, "httpVersion": "http/1.1",
                     "headers": [{"name": k, "value": v} for k, v in (resp_headers or {"Content-Type": mime}).items()],
                     "cookies": [], "content": {"size": len(body), "mimeType": mime, "text": body},
                     "redirectURL": "", "headersSize": -1, "bodySize": -1},
        "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0},
    }
    if encoding:
        e["response"]["content"]["encoding"] = encoding
    if post is not None:
        e["request"]["postData"] = {"mimeType": post_mime, "text": post}
    e.update(extra)
    return e


def har(*entries) -> dict:
    es = [copy.deepcopy(e) for e in entries]
    for i, e in enumerate(es):
        e["_index"] = i
    return {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [], "entries": es}}


def write_tape(dir_: str, h: dict, start_url: str | None = None) -> str:
    os.makedirs(dir_, exist_ok=True)
    with open(os.path.join(dir_, "tape.har"), "w", encoding="utf-8") as f:
        json.dump(h, f)
    with open(os.path.join(dir_, "trumanflow.json"), "w", encoding="utf-8") as f:
        json.dump({"start_url": start_url, "completeness": None}, f)
    return dir_
