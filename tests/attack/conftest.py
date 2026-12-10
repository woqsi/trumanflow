# ruff: noqa: E501
"""Fixtures for the QA attack suite.

Each attack asserts the 0.1.0 contract (woqsi/ops#55, decided 7 Dec 2026), or, where the contract is silent, what
the README promises. Tapes are recorded through the CLI with --key-file next to the tape, never in ~/.trumanflow.

* Runs headless and offline: every site is a local demo server in tests/sites/, every secret is made up.
* Chrome tests are skipped when no Chrome or Chromium is installed.
* Slow tests (attach mode, extra agent variants) run only with TF_SLOW=1.

    pytest tests/attack -q                 # default set
    TF_SLOW=1 pytest tests/attack -q       # everything
"""

from __future__ import annotations

import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SITES = os.path.join(os.path.dirname(HERE), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

sys.path.insert(0, HERE)
from atk import HAVE_CHROME, SLOW, rec, run_agent  # noqa: E402
from driver import set_start_url  # noqa: E402

from trumanflow.har import load_har  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line("markers", "chrome: needs Chrome or Chromium")
    config.addinivalue_line("markers", "slow: long-running attack; set TF_SLOW=1 to run")


def pytest_collection_modifyitems(config, items):
    for it in items:
        if "chrome" in it.keywords and not HAVE_CHROME:
            it.add_marker(pytest.mark.skip(reason="needs Chrome or Chromium"))
        if "slow" in it.keywords and not SLOW:
            it.add_marker(pytest.mark.skip(reason="slow attack: set TF_SLOW=1"))


# ---- the leaky site: one raw and one default recording ------------------------------------------------------
@pytest.fixture(scope="session")
def leak(tmp_path_factory):
    from leak_flow import human
    from leaky import LeakySite
    site = LeakySite().start()
    base = tmp_path_factory.mktemp("leak")
    raw_dir, red_dir = str(base / "raw"), str(base / "redacted")

    meta_raw = rec(raw_dir, lambda port: human(port, site.url), redact=False)
    meta_red = rec(red_dir, lambda port: human(port, site.url))
    site.stop()
    return {"raw": load_har(os.path.join(raw_dir, "tape.har")), "red": load_har(os.path.join(red_dir, "tape.har")),
            "raw_dir": raw_dir, "red_dir": red_dir, "meta_raw": meta_raw, "meta_red": meta_red}


# ---- the shop: one human recording, agent variants run on demand (cached) ------------------------------------
class ShopRuns:
    def __init__(self, shop, tape, human_seen, tmp):
        self.shop, self.tape, self.human, self.tmp = shop, tape, human_seen, tmp
        self.cache: dict = {}

    def run(self, name: str, *flags, strict: bool = False, opts: tuple = ()):
        """Run shop_agent.py with `flags` under `trumanflow run`; `opts` are extra trumanflow flags (--fail-on ...)."""
        key = (name, flags, strict, opts)
        if key not in self.cache:
            before = len(self.shop.hits)
            seen_p, rep = os.path.join(self.tmp, f"seen_{name}.json"), os.path.join(self.tmp, f"report_{name}.json")
            r, d = run_agent(self.tape, "shop_agent.py", "--out", seen_p, *flags, report=rep,
                             extra=(("--strict",) if strict else ()) + tuple(opts), SHOP_A=self.shop.url_a, SHOP_B=self.shop.url_b)
            seen = json.load(open(seen_p)) if os.path.exists(seen_p) else {}
            self.cache[key] = {"rc": r.returncode, "report": d, "seen": seen, "hits": self.shop.hits[before:],
                               "out": r.stdout + r.stderr}
        return self.cache[key]


@pytest.fixture(scope="session")
def shop(tmp_path_factory):
    from shop import Shop
    from shop_agent import flow, parser
    s = Shop().start()
    base = tmp_path_factory.mktemp("shop")
    tape = str(base / "tape")
    human_seen: dict = {}

    async def human(port):
        human_seen.update(await flow(port, s.url_a, s.url_b, parser().parse_args([])))
    meta = rec(tape, human)
    set_start_url(tape, s.url_a + "/")
    runs = ShopRuns(s, tape, human_seen, str(base))
    runs.meta = meta
    yield runs
    s.stop()


# ---- the edge site: completeness probes and escapes ----------------------------------------------------------
@pytest.fixture(scope="session")
def edge():
    from edge import Edge
    e = Edge().start()
    yield e
    e.http.shutdown()


def record_edge(edge, out: str, path: str):
    from edge_agents import clean, escape
    if path == "/c":
        meta = rec(out, lambda port: escape(port, edge.url, human=True))
    else:
        meta = rec(out, lambda port: clean(port, edge.url, path))
    set_start_url(out, edge.url + path)
    return meta, load_har(os.path.join(out, "tape.har"))


@pytest.fixture(scope="session")
def clean_tape(edge, tmp_path_factory):
    out = str(tmp_path_factory.mktemp("clean") / "tape")
    meta, h = record_edge(edge, out, "/clean")
    return {"dir": out, "meta": meta, "har": h}


@pytest.fixture(scope="session")
def escape_run(edge, tmp_path_factory):
    """Record the escape page, then replay it in `run` mode with an agent that also opens targets and a popup."""
    base = tmp_path_factory.mktemp("escape")
    tape = str(base / "tape")
    meta, h = record_edge(edge, tape, "/c")
    hb, before = len(edge.hits), edge.counters()
    r, d = run_agent(tape, "edge_agents.py", "escape", report=str(base / "report.json"), EDGE_BASE=edge.url)
    import time
    time.sleep(1)
    after = edge.counters()
    return {"tape": tape, "har": h, "meta": meta, "rc": r.returncode, "report": d, "hits": edge.hits[hb:],
            "delta": {k: after[k] - before[k] for k in after}, "out": r.stdout + r.stderr}

