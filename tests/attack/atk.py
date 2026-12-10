"""Shared helpers for the attack suite (kept out of conftest.py so test modules can import them)."""

from __future__ import annotations

import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import tf  # noqa: E402
from driver import agent_cmd  # noqa: E402

from trumanflow.chrome import ChromeNotFound, find_chrome  # noqa: E402

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False

SLOW = os.environ.get("TF_SLOW") == "1"
PENDING = "contract"


def pending(reason: str = ""):
    return pytest.mark.xfail(strict=False, reason=PENDING + (f": {reason}" if reason else ""))


def key_for(tape: str) -> str:
    return tape.rstrip("/") + ".key"


def rec(out: str, until, redact: bool = True) -> dict:
    """Record through the CLI (`trumanflow record --headless`), with the key in a file next to the tape so nothing is
    written under ~/.trumanflow. Returns the sidecar (trumanflow.json)."""
    from contract_kit import record_cli
    extra = ["--no-redact"] if not redact else ["--key-file", key_for(out)]
    r = record_cli(out, until, *extra)
    if r["meta"] is None:
        raise RuntimeError(f"record failed (exit {r['rc']}):\n{r['stdout'][-800:]}{r['stderr'][-1500:]}")
    return r["meta"]


def run_agent(tape: str, script: str, *args, report: str, extra: tuple = (), timeout: float = 120, **env):
    if os.path.exists(key_for(tape)):
        extra = ("--key-file", key_for(tape), *extra)
    r = tf("run", tape, "--mode", "browser", "--quiet", "--timeout", timeout, "--report", report, *extra, "--",
           *agent_cmd(script, *args), timeout=timeout + 120, **env)
    d = json.load(open(report)) if os.path.exists(report) else None
    return r, d


