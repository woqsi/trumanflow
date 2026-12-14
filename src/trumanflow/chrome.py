"""Find, start and stop a Chrome with remote debugging. No Playwright: just the Chrome you have."""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import subprocess
import sys
import time

from .cdp import CDP, browser_ws_url, is_up

MAC_PATHS = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
]
LINUX_NAMES = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"]
WINDOWS_PATHS = [
    os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
    os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
    os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
]

# Keep Chrome's own background traffic down; none of this changes how pages behave.
QUIET_FLAGS = [
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-domain-reliability",
    "--no-pings",
    "--metrics-recording-only",
]


class ChromeNotFound(RuntimeError):
    pass


def find_chrome(explicit: str | None = None) -> str:
    cand = explicit or os.environ.get("TRUMANFLOW_CHROME")
    if cand:
        if os.path.exists(cand) or shutil.which(cand):
            return shutil.which(cand) or cand
        raise ChromeNotFound(f"Chrome not found at {cand}")
    paths = MAC_PATHS if sys.platform == "darwin" else WINDOWS_PATHS if os.name == "nt" else []
    for p in paths:
        if os.path.exists(p):
            return p
    for n in LINUX_NAMES:
        p = shutil.which(n)
        if p:
            return p
    raise ChromeNotFound("Chrome or Chromium not found. Install it, or pass --chrome PATH (or set TRUMANFLOW_CHROME).")


def _running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def linux_flags() -> list[str]:
    """Flags Chrome needs on Linux CI runners and in containers."""
    if not sys.platform.startswith("linux"):
        return []
    flags = ["--disable-dev-shm-usage"]  # Docker's /dev/shm is 64 MB by default, too small for Chrome
    if os.environ.get("CI") or _running_as_root():
        # GitHub's Linux runners have no user namespaces for the sandbox, and Chrome refuses to run as root
        # (the usual case in Docker) with the sandbox on.
        flags.append("--no-sandbox")
    return flags


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


KEYCHAIN_FLAGS = ("--use-mock-keychain", "--password-store=basic")


def launch(
    profile_dir: str,
    port: int,
    *,
    chrome: str | None = None,
    headless: bool = False,
    netlog: str | None = None,
    extra_args: list[str] | None = None,
    stderr_path: str | None = None,
    timeout: float = 30,
    online: bool = False,
) -> subprocess.Popen:
    """`online`: this Chrome reaches the real network (`record`, `browser --passthrough`)."""
    exe = find_chrome(chrome)
    os.makedirs(profile_dir, exist_ok=True)
    # every Chrome trumanflow starts has a throwaway profile, so it never asks the OS keychain: on macOS a fresh
    # profile would otherwise pop a "Keychain Not Found" dialog, which can hang a background or CI run (Akhil, 10 Dec)
    args = [exe, f"--user-data-dir={profile_dir}", f"--remote-debugging-port={port}",
            "--remote-debugging-address=127.0.0.1", *QUIET_FLAGS, *KEYCHAIN_FLAGS]
    if os.environ.get("TRUMANFLOW_TEST_CHROME"):
        # Test-only (not in the README): the test suite sets this so no Chrome window opens.
        headless = True
        args += [x for x in os.environ.get("TRUMANFLOW_TEST_CHROME_ARGS", "").split("|") if x]
    if headless:
        args.append("--headless=new")
    if headless or not online:
        # No info bars: Chrome for Testing's banner and the warning for flags such as --no-sandbox (added on Linux CI
        # and in Docker) each take about 56 px off the page, so record and replay laid the same page out at different
        # heights, and on the example tape the footer covered the login button. A visible Chrome on the real network
        # keeps them: in `record` the --no-sandbox warning tells the person browsing that the sandbox is off.
        # (`browser --passthrough` passes --test-type, which hides that warning, as in 0.1.0.)
        args.append("--disable-infobars")
    if netlog:
        args += [f"--log-net-log={netlog}", "--net-log-capture-mode=Everything"]
    args += linux_flags()
    args += list(extra_args or [])
    args.append("about:blank")
    err = open(stderr_path, "ab") if stderr_path else subprocess.DEVNULL
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=err)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if is_up(port):
            return proc
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    proc.kill()
    raise RuntimeError(f"Chrome did not open its debugging port {port} (see {stderr_path or 'stderr'})")


async def close(port: int, proc: subprocess.Popen | None = None, timeout: float = 10):
    """Close Chrome gracefully over CDP (so NetLog is finalised), then make sure it is gone."""
    try:
        c = await CDP.connect(browser_ws_url(port))
        try:
            await c.send("Browser.close", timeout=3)
        except Exception:  # noqa: BLE001
            pass
        await c.close()
    except Exception:  # noqa: BLE001
        pass
    if proc is None:
        return
    deadline = time.time() + timeout
    while proc.poll() is None and time.time() < deadline:
        await asyncio.sleep(0.2)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


async def navigate_first_tab(port: int, url: str):
    """Point the first ordinary tab at `url` (used after the recorder or replay is attached)."""
    c = await CDP.connect(browser_ws_url(port))
    try:
        targets = (await c.send("Target.getTargets"))["targetInfos"]
        page = next((t for t in targets if t["type"] == "page" and not t["url"].startswith("chrome")), None)
        if page is None:
            await c.send("Target.createTarget", {"url": url})
            return
        sid = (await c.send("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True}))["sessionId"]
        await c.send("Page.navigate", {"url": url}, sid)
        await c.send("Target.detachFromTarget", {"sessionId": sid})
    finally:
        await c.close()
