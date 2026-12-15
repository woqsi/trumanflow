"""QA 0.1.1 agent (woqsi/ops#172): Playwright popup scenarios on popup_site.py, as a person in `record` or an agent
under `run`. Every popup here has no opener unless the step name says so.

    python pw_popup_scenarios.py SCENARIO OUT

SCENARIO:
  kinds      the five popup kinds one after another (target=_blank, noreferrer, window.open noopener, rel=opener,
             window.open with an opener);
  openers    six popups with an opener (a control that stalls on no build);
  blob-worker  a page whose dedicated worker comes from a blob: URL and fetches (control for woqsi/ops#178);
  row        three noopener popups in a row;
  selfclose  a noopener popup that closes itself, then another popup;
  nest       a noopener popup that opens a noopener popup;
  frames     a noopener popup with a cross-site iframe that fetches, and a dedicated worker that fetches;
  frames-opener, frames-direct  the same page in a popup with an opener, or in the agent's own tab (controls).
CDP URL: TRUMANFLOW_CDP_URL; the home page: TRUMANFLOW_START_URL. Writes {"steps": [{name, ok, ms, value|error}]}.
"""

import json
import os
import sys
import time

from playwright.sync_api import sync_playwright

scenario, out = sys.argv[1], sys.argv[2]
WAIT = 15_000
steps = []


def step(name, fn):
    t = time.time()
    try:
        v = fn()
        steps.append({"name": name, "ok": True, "ms": round((time.time() - t) * 1000), "value": v})
    except Exception as e:  # noqa: BLE001  (the test reads every step)
        steps.append({"name": name, "ok": False, "ms": round((time.time() - t) * 1000),
                      "error": f"{type(e).__name__}: {str(e).splitlines()[0][:200]}"})


def popup(page, sel):
    with page.expect_popup(timeout=WAIT) as pop:
        page.click(sel)
    pp = pop.value
    pp.wait_for_load_state(timeout=WAIT)
    return pp


def read(page, sel):
    def f():
        pp = popup(page, sel)
        text = pp.locator("#helptext").inner_text(timeout=5_000)
        pp.close()
        return text
    return f


with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
    page = browser.contexts[0].new_page()
    page.goto(os.environ["TRUMANFLOW_START_URL"], timeout=15_000)
    if scenario == "kinds":
        for sel in ("#help", "#help-noref", "#helpjs-noopener", "#help-opener", "#helpjs"):
            step(sel, read(page, sel))
    elif scenario == "openers":
        for sel in ("#help-opener", "#helpjs") * 3:
            step(sel, read(page, sel))
    elif scenario == "blob-worker":
        def blobw():
            page.goto(os.environ["TRUMANFLOW_START_URL"].rstrip("/") + "/blobw", timeout=15_000)
            page.wait_for_function("document.getElementById('wres').textContent === 'worker ok'", timeout=WAIT)
            return page.locator("#wres").inner_text()
        step("blob worker", blobw)
    elif scenario == "row":
        for sel in ("#row1", "#row2", "#row3"):
            step(sel, read(page, sel))
    elif scenario == "selfclose":
        def bye():
            pp = popup(page, "#bye")
            pp.wait_for_event("close", timeout=WAIT)
            return "closed itself"
        step("#bye", bye)
        step("#help after", read(page, "#help"))
    elif scenario == "nest":
        def nest():
            p1 = popup(page, "#nest")
            first = p1.locator("#helptext").inner_text(timeout=5_000)
            p2 = popup(p1, "#next")
            return [first, p2.locator("#helptext").inner_text(timeout=5_000)]
        step("#nest", nest)
    elif scenario in ("frames", "frames-opener", "frames-direct"):
        def frames():
            if scenario == "frames-direct":
                pp = page
                pp.goto(os.environ["TRUMANFLOW_START_URL"].rstrip("/") + "/frames", timeout=15_000)
            else:
                pp = popup(page, "#frames" if scenario == "frames" else "#frames-op")
            pp.wait_for_function("document.getElementById('wres').textContent === 'worker ok'", timeout=WAIT)
            ftext = pp.frame_locator("#f").locator("#ftext")
            ftext.filter(has_text="frame ok").wait_for(timeout=WAIT)
            return [pp.locator("#wres").inner_text(), ftext.inner_text()]
        step("#frames", frames)
    else:
        raise SystemExit(f"unknown scenario {scenario}")
    with open(out, "w") as f:
        json.dump({"scenario": scenario, "steps": steps}, f)
    page.close()  # disconnect only: in `record` the recording Chrome stays up until the recorder stops
