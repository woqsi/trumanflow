"""The README's promises (AC 1) and the CI workflow (AC 41), checked statically."""

import os
import re

HERE = os.path.dirname(__file__)
README = open(os.path.join(HERE, "..", "README.md"), encoding="utf-8").read()
CI = open(os.path.join(HERE, "..", ".github", "workflows", "ci.yml"), encoding="utf-8").read()

BANNED = ["did your agent do what a human did", "can't tell from the real one", "can’t tell from the real one",
          "byte for byte", "nothing leaves your machine", "nothing reaches the real site"]


def test_ac1_no_banned_phrases():
    low = README.lower()
    for phrase in BANNED:
        assert phrase not in low, phrase


def test_ac1_headline_and_first_sentence():
    assert README.startswith("# trumanflow: freeze a website for your browser agent")
    assert ("Record a flow once in Chrome. trumanflow answers every request from the recording, offline, so you can "
            "reproduce an agent failure or regression-test a fixed flow without touching the real site.") in README


def test_ac1_when_not_to_use_this_and_ci_recipe():
    section = README.split("## When not to use this", 1)[1].split("\n## ", 1)[0]
    assert "3 to 6" in section and "87–100%" in section and "botcage" in section
    assert "--fail-on missed,off-script,values" in README and "TRUMANFLOW_KEY" in README


def test_ac1_redaction_misses_m1_to_m8_and_scan_wording():
    for i in range(1, 9):
        assert f"M{i}." in README
    assert "safety net" not in README.lower() and "independent" in README


def test_ac36_attach_warning_and_chrome_136_rule():
    assert "--host-resolver-rules" in README and "--user-data-dir" in README and "Chrome 136" in README


def test_ac41_ci_pins_chrome_for_testing_on_linux():
    assert "ubuntu-latest" in CI and "browser-actions/setup-chrome" in CI
    assert re.search(r'chrome-version:\s*"\d+\.\d+\.\d+\.\d+"', CI)  # an exact version, not "stable"
    assert "TRUMANFLOW_CHROME:" in CI
    # every test runs on every OS: 0.1.0 skipped five on Linux, fixed in 0.1.1
    assert "--deselect" not in CI and not re.search(r"pytest[^\n]*\s-k\s", CI)
