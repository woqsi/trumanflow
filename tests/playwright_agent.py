"""The README's Playwright snippet as an agent on the bundled quotes.toscrape.com tape, with real clicks.

    trumanflow run examples/quotes-toscrape/tape -- python tests/playwright_agent.py
"""

import os

from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
    page = browser.contexts[0].pages[0]
    page.goto(os.environ["TRUMANFLOW_START_URL"])
    page.click("a[href='/login']")
    page.fill("#username", "example-user")
    page.fill("#password", "example-password-123")
    page.click("input[type=submit]", timeout=10_000)  # the click a too-short viewport used to block
    page.wait_for_selector("a[href='/logout']")
    page.click("li.next a")
    page.wait_for_url("**/page/2/")
    print("playwright agent: page 2 has", page.locator(".quote").count(), "quotes")
    page.click("a[href='/logout']")
    page.wait_for_selector("a[href='/login']")
    browser.close()
