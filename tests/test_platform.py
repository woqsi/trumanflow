"""Platform fixes that can be tested on any OS: Windows signal handling and paths, Linux container flags."""

import asyncio
import os
import signal
import sys

import pytest

from trumanflow import chrome, cli


def test_ctrl_c_sets_the_stop_event_without_loop_signal_handlers(monkeypatch):
    """Windows has no loop.add_signal_handler: Ctrl+C must still stop `serve`, `browser` and `record` cleanly."""
    if not hasattr(signal, "raise_signal"):
        pytest.skip("needs signal.raise_signal")

    async def scenario():
        loop = asyncio.get_running_loop()

        def no_handlers(*a, **k):
            raise NotImplementedError
        monkeypatch.setattr(loop, "add_signal_handler", no_handlers)
        ev = cli._interrupt_event()
        signal.raise_signal(signal.SIGINT)
        await asyncio.wait_for(ev.wait(), 2)
        return ev.is_set()

    old = signal.getsignal(signal.SIGINT)
    try:
        assert asyncio.run(scenario())
    finally:
        signal.signal(signal.SIGINT, old)


def test_tape_name_with_a_windows_separator_is_a_path(monkeypatch):
    monkeypatch.setattr(os, "sep", "\\")
    monkeypatch.setattr(os, "altsep", "/")
    assert cli._tape_dir("tapes/checkout", "tapes") == "tapes/checkout"
    assert cli._tape_dir("C:\\work\\checkout", "tapes") == "C:\\work\\checkout"
    assert cli._tape_dir("checkout", "tapes") == os.path.join("tapes", "checkout")


@pytest.mark.parametrize("platform,ci,root,expected", [
    ("darwin", "1", True, []),
    ("linux", "", False, ["--disable-dev-shm-usage"]),
    ("linux", "true", False, ["--disable-dev-shm-usage", "--no-sandbox"]),
    ("linux", "", True, ["--disable-dev-shm-usage", "--no-sandbox"]),  # Docker runs as root
])
def test_linux_flags(monkeypatch, platform, ci, root, expected):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("CI", ci)
    monkeypatch.setattr(chrome, "_running_as_root", lambda: root)
    assert chrome.linux_flags() == expected
