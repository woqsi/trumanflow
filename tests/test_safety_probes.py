"""Safety (contract §5): AC 35's 19 probes, in `run` mode and `browser` mode, and AC 40 (WebSocket report line).

Every probe aims at a live server on this machine. In a Chrome trumanflow starts, none may reach it: 0 HTTP hits,
0 WebSocket connections, 0 UDP packets, 0 TCP connections to the probe ports.
"""

import json
import os
import signal
import subprocess
import sys
import time

import pytest
from probe_site import AGENT, ProbeSite, write_tape

from trumanflow.chrome import ChromeNotFound, find_chrome

HERE = os.path.dirname(__file__)
SRC = os.path.join(HERE, "..", "src")

try:
    find_chrome()
    HAVE_CHROME = True
except ChromeNotFound:
    HAVE_CHROME = False
pytestmark = pytest.mark.skipif(not HAVE_CHROME, reason="needs Chrome or Chromium")


@pytest.fixture(scope="module")
def site():
    s = ProbeSite().start()
    yield s
    s.stop()


# Chrome's Local Network Access check blocks a replayed page (it has no real address, so it counts as public)
# from reaching loopback and LAN addresses. That would make these local probes pass by accident, while the same
# probe to a public IP would get out. Turning it off makes the local server stand in for a public host.
LNA_OFF = ("--disable-features=LocalNetworkAccessChecks,LocalNetworkAccessChecksWebSockets,"
           "PrivateNetworkAccessSendPreflights,PrivateNetworkAccessRespectPreflightResults,"
           "BlockInsecurePrivateNetworkRequests")


def _env():
    return dict(os.environ, PYTHONPATH=SRC, TRUMANFLOW_TEST_CHROME_ARGS=LNA_OFF)


def _run_mode(tmp_path, site, host, *flags):
    origin = f"http://{host}:{site.http_port}"
    tape = tmp_path / f"tape-{host}"
    write_tape(str(tape), site.tape(origin), origin + "/")
    agent = tmp_path / "agent.py"
    agent.write_text(AGENT.format(src=SRC))
    report = tmp_path / f"r-{host}.json"
    before = site.counters()
    r = subprocess.run([sys.executable, "-m", "trumanflow", "run", str(tape), "--mode", "browser", "--quiet", *flags,
                        "--timeout", "60", "--report", str(report), "--", sys.executable, str(agent)],
                       capture_output=True, text=True, timeout=180, env=_env())
    time.sleep(2)  # late packets
    after = site.counters()
    return r, json.loads(report.read_text()), {k: after[k] - before[k] for k in after}


def test_probes_reach_the_site_without_the_locks(tmp_path, site):
    """Control: with --passthrough (no locks), the probes do get out, so a 0 below means they were stopped."""
    _, _, delta = _run_mode(tmp_path, site, "localhost", "--passthrough")
    assert delta["http"] >= 8 and delta["ws"] >= 1 and delta["udp"] >= 1 and delta["tcp"] >= 1, delta


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])  # probe 19: a tape recorded on localhost
def test_ac35_nineteen_probes_in_run_mode(tmp_path, site, host):
    r, d, delta = _run_mode(tmp_path, site, host)
    assert delta == {"http": 0, "ws": 0, "udp": 0, "tcp": 0}, (delta, site.hits[-10:], site.ws_conns[-5:], r.stderr[-800:])
    off = {c["url"].split("/esc/")[1].split("/")[0] for c in d["calls"] if "/esc/" in c["url"] and c["entry"] is None}
    assert {"newtarget", "newcontext", "popup", "worker"} <= off, off  # they reached the replay, and stopped there


def test_ac35_probes_in_browser_mode(tmp_path, site):
    origin = f"http://127.0.0.1:{site.http_port}"
    tape = tmp_path / "tape-browser"
    write_tape(str(tape), site.tape(origin, "r2"), origin + "/")
    before = site.counters()
    p = subprocess.Popen([sys.executable, "-m", "trumanflow", "browser", str(tape), "--headless", "--quiet",
                          "--report", str(tmp_path / "rb.json")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, env=_env())
    port = None
    for line in p.stdout:
        if line.startswith("CDP endpoint:"):
            port = int(line.split("127.0.0.1:")[1].split()[0])
        if line.startswith("Ctrl+C"):
            break
    agent = tmp_path / "agent_b.py"
    agent.write_text(AGENT.format(src=SRC))
    subprocess.run([sys.executable, str(agent)], env=dict(_env(), TRUMANFLOW_CDP_PORT=str(port),
                                                          TRUMANFLOW_START_URL=origin + "/"), timeout=60)
    p.send_signal(signal.SIGINT)
    p.communicate(timeout=60)
    time.sleep(2)
    after = site.counters()
    assert {k: after[k] - before[k] for k in after} == {"http": 0, "ws": 0, "udp": 0, "tcp": 0}


def test_ac40_websocket_report_line(tmp_path, site):
    r, d, _ = _run_mode(tmp_path, site, "127.0.0.1")
    assert any("/esc/ws/" in w["url"] for w in d["websockets"]), d["websockets"]
    assert "WebSockets aren't replayed" in r.stdout
    assert all("live_connection_possible" not in w for w in d["websockets"])  # branch A: blocked in run mode
