"""QA 0.1.1 agent (woqsi/ops#172): a Playwright agent attached with connect_over_cdp opens a popup and reads it.

    python pw_popup_agent.py MODE OUT

MODE:
  link    clicks a target=_blank link (the #172 repro);
  script  clicks a button whose handler calls window.open.
Writes {"popup": <the popup's #helptext or null>, "error": ...} to OUT.
"""

import json
import os
import sys

from playwright.sync_api import sync_playwright

mode, out = sys.argv[1], sys.argv[2]
seen = {"mode": mode, "popup": None, "error": None}
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
    page = browser.contexts[0].new_page()
    page.goto(os.environ["TRUMANFLOW_START_URL"], timeout=10_000)
    try:
        with page.expect_popup(timeout=10_000) as pop:
            page.click("#help" if mode == "link" else "#helpjs")
        pp = pop.value
        pp.wait_for_load_state(timeout=10_000)
        seen["popup"] = pp.locator("#helptext").inner_text(timeout=5_000)
    except Exception as e:  # noqa: BLE001  (the test reads what happened)
        seen["error"] = f"{type(e).__name__}: {str(e).splitlines()[0][:200]}"
    with open(out, "w") as f:
        json.dump(seen, f)
    browser.close()
