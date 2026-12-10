# Example: quotes.toscrape.com

`tape/` is a recording of [quotes.toscrape.com](https://quotes.toscrape.com).
- **The site:** a public sandbox that Zyte runs so developers can test scraping tools.
- **The flow:** open the home page, log in, go to page 2, log out.
- **The login:** made-up credentials (the sandbox accepts any).
- **Recorded:** 2026-12-07 in headless Chrome.

Replay it offline with the scripted stand-in agent:

```bash
trumanflow run tape -- python agent.py                              # MATCHED
trumanflow run tape -- python agent.py --skip-login                 # DIVERGED at the login step (exit 0)
trumanflow run tape --fail-on any -- python agent.py --skip-login   # the same, as a CI failure (exit 1)
trumanflow check tape                                               # completeness of the recording
trumanflow scan tape                                                # anything secret left? (nothing)
```

| File | What it is |
|---|---|
| `agent.py` | The stand-in agent: it drives Chrome over CDP. Replace it with your own agent. |
| `make_tape.py` | How the tape was recorded, using trumanflow from Python instead of the CLI. |
| `tape/tape.har` | The redacted recording, a standard HAR you can open in Chrome DevTools. |
| `tape/trumanflow.json` | What was recorded, the completeness check and what was redacted. |

**What was redacted:**
- the password and the session cookies.

**What was kept, on purpose:** the made-up username and the sandbox's public CSRF token (`--keep-field username --keep-field csrf_token`). Their values then compare in plain text, so the example needs no key. Don't keep fields like these on a real tape.

**Whose content this is:** the tape holds the sandbox's pages, styles, quotes and a Google Fonts stylesheet and font file. That content belongs to its owners and is included only as test data. It isn't covered by this repository's MIT licence.
