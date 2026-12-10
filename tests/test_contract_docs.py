# ruff: noqa: E501
"""Contract tests (trumanflow 0.1.0, woqsi/ops#55): README, the Playwright snippet, and the CI workflow.

ACs 1, 2 and 41 (the static part; the Linux Docker run is the gate's). From the contract only.
"""

from __future__ import annotations

import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sites"))

from contract_kit import ROOT, needs_chrome, run_cli  # noqa: E402

README = os.path.join(ROOT, "README.md")
BANNED = ["did your agent do what a human did", "can't tell from the real one", "can’t tell from the real one",
          "byte for byte", "byte-for-byte", "nothing leaves your machine"]


def readme() -> str:
    with open(README, encoding="utf-8") as f:
        return f.read()


# ---- AC 1 ------------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("phrase", BANNED)
def test_ac1_banned_phrase_absent(phrase):
    assert phrase not in readme().lower()


def test_ac1_nothing_reaches_the_real_site_is_scoped():
    """An unscoped "nothing reaches the real site" is banned; it may appear only where the same sentence scopes it
    to the Chrome trumanflow starts."""
    text = readme()
    for m in re.finditer(r"[^.\n]*nothing reaches the real site[^.\n]*", text, re.I):
        s = m.group(0).lower()
        assert "trumanflow starts" in s or "chrome trumanflow" in s, f"unscoped: {m.group(0).strip()!r}"


def test_ac1_safety_claim_wording():
    t = re.sub(r"\s+", " ", readme()).lower()
    assert "no request from the page, or from anything it opens, reaches any host" in t


def test_ac1_headline_and_first_sentence():
    t = readme()
    assert t.lstrip().splitlines()[0].strip().lstrip("# ").lower().startswith("trumanflow: freeze a website for your browser agent")
    assert "trumanflow answers every request from the recording, offline" in re.sub(r"\s+", " ", t)


def test_ac1_when_not_to_use_this():
    t = readme()
    m = re.search(r"^#+ .*when not to use this.*$", t, re.I | re.M)
    assert m, "no 'When not to use this' section"
    section = t[m.end():]
    nxt = re.search(r"^#+ ", section, re.M)
    section = section[:nxt.start()] if nxt else section
    assert "botcage" in section.lower(), "botcage not named"
    assert re.search(r"\b3\b.{0,12}\b6\b", section) and re.search(r"87", section), "experiment 1's numbers missing"


def test_ac1_ci_recipe():
    t = readme()
    assert "--fail-on missed,off-script,values" in t and "TRUMANFLOW_KEY" in t


# ---- AC 2: the README's Playwright snippet on the bundled tape --------------------------------------------------------------------
AGENT = '''
import os
from playwright.sync_api import sync_playwright

with sync_playwright() as playwright:
{snippet}
    page.wait_for_selector(".quote")
    page.click("a[href='/login']")
    page.fill("#username", "{user}")
    page.fill("#password", "{pw}")
    page.click("input[type=submit]")
    page.wait_for_selector("a[href='/logout']")
    page.click("li.next a")
    page.wait_for_url("**/page/2/")
    page.click("a[href='/logout']")
    page.wait_for_selector("a[href='/login']")
    page.wait_for_timeout(1000)
'''


@needs_chrome
def test_ac2_playwright_snippet_passes_on_the_bundled_tape(tmp_path):
    pytest.importorskip("playwright", reason="install playwright (python) to run AC 2; it's dev-only")
    m = re.search(r"Playwright \(Python\):\s*```python\n(.*?)```", readme(), re.S)
    assert m, "no Playwright (Python) snippet in the README"
    snippet = "\n".join("    " + line for line in m.group(1).strip().splitlines())
    src = open(os.path.join(ROOT, "examples", "quotes-toscrape", "agent.py"), encoding="utf-8").read()
    user = re.search(r'USERNAME\s*=\s*"([^"]*)"', src).group(1)
    pw = re.search(r'PASSWORD\s*=\s*"([^"]*)"', src).group(1)
    agent = tmp_path / "pw_agent.py"
    agent.write_text(AGENT.format(snippet=snippet, user=user, pw=pw))
    tape = os.path.join(ROOT, "examples", "quotes-toscrape", "tape")
    r = run_cli(tape, [sys.executable, str(agent)], "--fail-on", "missed,off-script,order")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


# ---- AC 41 (static part): the CI workflow --------------------------------------------------------------------------------------------
def test_ac41_workflow_runs_linux_and_macos_with_pinned_chrome():
    wf = os.path.join(ROOT, ".github", "workflows", "ci.yml")
    text = open(wf, encoding="utf-8").read()
    assert "ubuntu" in text and "macos" in text
    assert re.search(r"chrome[-_ ]?(for[-_ ]testing|version)[^\n]*\b1\d\d\.\d+\.\d+\.\d+\b", text, re.I) or \
        re.search(r"browser-actions/setup-chrome[\s\S]{0,200}chrome-version:\s*['\"]?\d+\.\d+\.\d+\.\d+", text), \
        "Chrome for Testing isn't pinned to an exact version"
    assert re.search(r"\bpytest\b", text) and "--ignore=tests/attack" not in text, "CI should run the whole suite"
