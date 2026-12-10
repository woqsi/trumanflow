"""Pre-release check: drive a trumanflow replay through chrome-devtools-mcp over MCP stdio, the way Claude would.

Needs Node (npx fetches chrome-devtools-mcp). Run from the repo root:
    python scripts/mcp_pairing.py /tmp/trumanflow-mcp

The scripted MCP client logs in but skips the Help popup the recording opened, so the report should list
exactly that one missed step, with 0 requests to the real site.
"""
import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import time

REPO = os.getcwd()
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, os.path.join(REPO, "tests"))
from agent import TEST_PASSWORD, TEST_USER, flow  # noqa: E402
from demo_site import DemoSite  # noqa: E402

from trumanflow import chrome  # noqa: E402
from trumanflow.record import record  # noqa: E402

W = sys.argv[1]
os.makedirs(W, exist_ok=True)
site = DemoSite().start()
tape = os.path.join(W, "mcp-shop")
if not os.path.exists(os.path.join(tape, "tape.har")):
    async def until(port):
        await flow(port, site.url + "/", skip_cart=True)
    asyncio.run(record(tape, headless=True, until=until, log=lambda m: None))
hits_before = len(site.hits)

port = chrome.free_port()
env = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
tf = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", tape, "--headless", "--port", str(port),
                       "--start-url", "about:blank", "--quiet"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      text=True)
while not chrome.is_up(port):
    time.sleep(0.2)
time.sleep(1)

mcp = subprocess.Popen(["npx", "-y", "chrome-devtools-mcp@latest", f"--browser-url=http://127.0.0.1:{port}",
                        "--no-usage-statistics"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                       stderr=open(os.path.join(W, "mcp.stderr"), "w"), text=True, bufsize=1)
nid = 0


def rpc(method, params=None, notify=False):
    global nid
    msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if not notify:
        nid += 1
        msg["id"] = nid
    mcp.stdin.write(json.dumps(msg) + "\n")
    mcp.stdin.flush()
    if notify:
        return None
    while True:
        line = mcp.stdout.readline()
        if not line:
            raise RuntimeError("MCP server exited; see mcp.stderr")
        r = json.loads(line)
        if r.get("id") == nid:
            if "error" in r:
                raise RuntimeError(json.dumps(r["error"]))
            return r["result"]


PAGE = None


def call(name, **args):
    if PAGE is not None and name != "list_pages":
        args.setdefault("pageId", PAGE)
    r = rpc("tools/call", {"name": name, "arguments": args})
    text = "\n".join(c.get("text", "") for c in r.get("content", []) if c.get("type") == "text")
    return text


def uid_for(snapshot, pattern):
    for line in snapshot.splitlines():
        if re.search(pattern, line):
            m = re.search(r"uid=([\w_-]+)", line)
            if m:
                return m.group(1)
    raise LookupError(f"{pattern!r} not in snapshot:\n{snapshot[:1500]}")


info = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "trumanflow-pairing-test", "version": "0"}})
print("server:", info.get("serverInfo"))
rpc("notifications/initialized", notify=True)
tools = {t["name"]: t for t in rpc("tools/list")["tools"]}
print("tools:", len(tools), sorted(tools)[:12], "...")

pages = call("list_pages")
PAGE = int(re.search(r"(\d+):", pages).group(1))
print(call("navigate_page", type="url", url=site.url + "/")[:200])
snap = call("take_snapshot")
call("click", uid=uid_for(snap, r'link "Log in"'))
time.sleep(1)
snap = call("take_snapshot")
call("fill", uid=uid_for(snap, r'textbox(?!.*password)'), value=TEST_USER)
snap = call("take_snapshot")
boxes = [ln for ln in snap.splitlines() if "textbox" in ln]
call("fill", uid=re.search(r"uid=([\w_-]+)", boxes[1]).group(1), value=TEST_PASSWORD)
call("click", uid=uid_for(snap, r'button "Log in"'))
time.sleep(1.5)
snap = call("take_snapshot")
logged_in = "Welcome back" in snap and "orders" in snap
print("after login:", [ln.strip() for ln in snap.splitlines() if "Welcome" in ln or "orders" in ln][:3])
net = call("list_network_requests")
print("network seen by the MCP:", len(re.findall(r"reqid=", net)), "requests")

mcp.terminate()
tf.send_signal(signal.SIGINT)
out, _ = tf.communicate(timeout=60)
print(out[-700:])
print("real site hits during MCP replay:", len(site.hits) - hits_before)
ok = logged_in and "0 not in replay" in out and out.count("   GET") == 1 and "/help" in out \
    and len(site.hits) == hits_before
print("PAIRING", "OK" if ok else "FAILED")
site.stop()
