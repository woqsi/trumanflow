"""QA 0.1.1 agent: the README's Playwright flow on the example tape with real pointer clicks, on the page a real
agent is likely to use.

    python pw_variant_agent.py MODE

MODE:
  pages0      browser.contexts[0].pages[0], as the README snippet (the 0.1.0 Linux failure);
  newpage     browser.contexts[0].new_page(), a fresh tab in the replay's context;
  newcontext  browser.new_context().new_page(), Playwright's own default viewport (1280x720);
  small       pages[0] after page.set_viewport_size(800x450): an agent that asks for a short window itself.
"""

import os
import sys

from playwright.sync_api import sync_playwright

mode = sys.argv[1]
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
    ctx = browser.contexts[0]
    if mode == "pages0":
        page = ctx.pages[0]
    elif mode == "newpage":
        page = ctx.new_page()
    elif mode == "newcontext":
        page = browser.new_context().new_page()
    elif mode == "small":
        page = ctx.pages[0]
        page.set_viewport_size({"width": 800, "height": 450})
    else:
        raise SystemExit(f"unknown mode {mode}")
    page.goto(os.environ["TRUMANFLOW_START_URL"])
    vp = page.evaluate("[innerWidth, innerHeight, devicePixelRatio]")
    print("viewport", vp, flush=True)
    page.click("a[href='/login']")
    page.fill("#username", "example-user")
    page.fill("#password", "example-password-123")
    page.click("input[type=submit]", timeout=10_000)
    page.wait_for_selector("a[href='/logout']")
    page.click("li.next a")
    page.wait_for_url("**/page/2/")
    page.click("a[href='/logout']")
    page.wait_for_selector("a[href='/login']")
    browser.close()
