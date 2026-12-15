"""QA 0.1.1 agent (woqsi/ops#172): a Playwright agent attached with connect_over_cdp opens a popup and reads it.

    python pw_popup_agent.py MODE OUT [WAIT_S]

MODE is the control it clicks on the popup site (POPUP_HOME in test_attack_0_1_1.py):
  link             <a target=_blank>: noopener by default in Chrome (the #172 repro);
  opener           <a target=_blank rel=opener>;
  noreferrer       <a target=_blank rel=noreferrer>;
  script           a button whose handler calls window.open(url): keeps the opener;
  script-noopener  window.open(url, '_blank', 'noopener').
WAIT_S is how long expect_popup waits (default 10). Writes {"popup": <the popup's #helptext or null>, "ms": ...,
"error": ...} to OUT.
"""

import json
import os
import sys
import time

from playwright.sync_api import sync_playwright

SELECTORS = {"link": "#help", "opener": "#help-opener", "noreferrer": "#help-noref", "script": "#helpjs",
             "script-noopener": "#helpjs-noopener"}
mode, out = sys.argv[1], sys.argv[2]
wait_ms = int(float(sys.argv[3]) * 1000) if len(sys.argv) > 3 else 10_000
seen = {"mode": mode, "popup": None, "ms": None, "error": None}
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
    page = browser.contexts[0].new_page()
    page.goto(os.environ["TRUMANFLOW_START_URL"], timeout=10_000)
    t = time.time()
    try:
        with page.expect_popup(timeout=wait_ms) as pop:
            page.click(SELECTORS[mode])
        pp = pop.value
        pp.wait_for_load_state(timeout=wait_ms)
        seen["popup"] = pp.locator("#helptext").inner_text(timeout=5_000)
    except Exception as e:  # noqa: BLE001  (the test reads what happened)
        seen["error"] = f"{type(e).__name__}: {str(e).splitlines()[0][:200]}"
    seen["ms"] = round((time.time() - t) * 1000)
    with open(out, "w") as f:
        json.dump(seen, f)
    browser.close()
