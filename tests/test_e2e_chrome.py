"""End to end in real headless Chrome: record the demo shop, then replay it to a scripted agent.

Skipped when no Chrome or Chromium is installed.
"""

import asyncio
import json
import os
import subprocess
import sys

import pytest
from agent import TEST_PASSWORD, flow
from demo_site import TEST_EMAIL, DemoSite
from helpers import set_start_url

from trumanflow.chrome import ChromeNotFound, find_chrome
from trumanflow.record import record

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False

pytestmark = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")
HERE = os.path.dirname(__file__)


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    site = DemoSite().start()
    out = tmp_path_factory.mktemp("tapes") / "shop"

    async def until(port):
        await flow(port, site.url + "/")
        await asyncio.sleep(1)

    meta = asyncio.run(record(str(out), start_url=None, headless=True, until=until, log=lambda m: None))
    set_start_url(out, site.url + "/")  # resealed: the sidecar's start_url is sealed (A7.5)
    yield out, meta, site
    site.stop()


def run_agent(tape, *args, tmp_path):
    report = tmp_path / "report.json"
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    r = subprocess.run([sys.executable, "-m", "trumanflow", "run", str(tape), "--mode", "browser", "--quiet",
                        # every kind but `secrets`: the fixture's login isn't recorded with --hash-secrets (#55)
                        "--timeout", "90", "--fail-on", "missed,off-script,values,fields,query,order,folded",
                        "--report", str(report), "--",
                        sys.executable, os.path.join(HERE, "agent.py"), *args],
                       env=env, capture_output=True, text=True, timeout=180)
    return r, json.loads(report.read_text()) if report.exists() else None


def test_recording_is_complete_and_redacted(recorded):
    out, meta, _ = recorded
    rep = meta["completeness"]
    assert rep["unexplained"] == 0 and rep["bodies_lost"] == [], rep
    assert meta["scan"]["high"] == 0 and meta["scan"]["medium"] == 0, meta["scan"]
    side = json.loads((out / "trumanflow.json").read_text())
    assert side["schema_version"] == 1 and side["tape_id"] and side["values_hashed"]["fields"] > 0  # AC 18
    tape = (out / "tape.har").read_text()
    for secret in (TEST_PASSWORD, TEST_EMAIL, "demo-user"):
        assert secret not in tape
    assert not (out / ".raw").exists()  # raw log, NetLog and profile are deleted
    urls = [e["request"]["url"] for e in json.loads(tape)["log"]["entries"]]
    assert any(u.endswith("/help") for u in urls)  # the popup's first request was caught
    assert any(u.endswith("/frame") for u in urls)  # and the iframe's


def test_agent_on_path_passes_without_touching_the_site(recorded, tmp_path):
    out, _, site = recorded
    before = len(site.hits)
    r, d = run_agent(out, tmp_path=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert d["verdict"] == "matched" and d["agent_requests_not_in_replay"] == 0
    assert [s["field"] for s in d["secrets_not_compared"]] == ["password"]  # listed, never silent (#55 Option B)
    assert len(site.hits) == before  # nothing reached the real site


def test_agent_that_skips_a_step_fails(recorded, tmp_path):
    r, d = run_agent(recorded[0], "--skip-cart", tmp_path=tmp_path)
    assert r.returncode == 1
    assert [m["url"].rsplit("/", 2)[-2:] for m in d["missed"]] == [["api", "cart"]]


def test_agent_that_wanders_fails(recorded, tmp_path):
    r, d = run_agent(recorded[0], "--wander", tmp_path=tmp_path)
    assert r.returncode == 1
    assert [m["url"].rsplit("/", 1)[-1] for m in d["off_script"]] == ["admin"]
