# trumanflow: freeze a website for your browser agent

> **Status: experimental (v0.1).** Maintained by Woq. Issues and pull requests are welcome, but there are no stability guarantees yet.

Record a flow once in Chrome. trumanflow answers every request from the recording, offline, so you can reproduce an agent failure or regression-test a fixed flow without touching the real site. When the run ends, it shows the first request where your agent's run differs from the recording, and everything after it.

Testing a browser agent against a live website is slow and flaky, and sometimes dangerous: the site changes, it rate-limits you, or your agent really does submit the form. trumanflow freezes the site instead.

1. **Record.** You click through the flow once. trumanflow records every network call in every tab, popup, iframe and worker (one exception for now: the script that starts a dedicated worker, see Limits). It then compares the recording with Chrome's own network log and reports anything it can't explain, so a gap doesn't go unnoticed.
2. **Replay.** Your agent drives an ordinary Chrome, and every request is answered from the recording, the same way every time. A request that isn't on the tape gets `404 not in replay`.
3. **Report.** You get the first divergence (the first agent step that differs from the recording, and why), then every missed step, off-script request, and value or field difference. You choose what fails CI with `--fail-on`.

**What it's for**, in this order:
1. **Reproducing a browser-agent bug offline**, from a fresh recording or from a DevTools HAR in a bug report.
2. **Regression-testing a fixed flow**: cached actions, compiled scripts, or a pinned model.
3. **CDP-native agents**: browser-use, chrome-devtools-mcp, and Playwright through `connect_over_cdp`. Agents that call HTTP APIs work too.

```bash
pip install trumanflow
```

Python 3.10+ and a Chrome or Chromium install. The only Python dependency is `websockets`. No Playwright, no Node. A recording is a standard HAR file, so you can open it in Chrome DevTools, and trumanflow can replay HAR files you already have.

## When not to use this

- **Model or prompt swaps.** In Woq's experiment 1, six current models left a single recording within 3 to 6 requests. In 87–100% of runs the tape alone couldn't give a verdict, and the models that left the path often did better than the one recorded. A tape answers only what was recorded.
- **Flows that write, then read back.** A recording can't take a write: a balance stays as recorded, and an "already paid?" list stays stale. That needs a stateful fake. For tool-calling agents, that's what Woq's [**botcage**](https://github.com/woqsi/botcage) is for.
- **Open-ended browsing.** There's no finite set of pages to record.

## Quick start

Try it on the example tape. It's a recording of [quotes.toscrape.com](https://quotes.toscrape.com), a public scraping sandbox, and it replays offline:

```bash
git clone https://github.com/woqsi/trumanflow && cd trumanflow && pip install .
trumanflow run examples/quotes-toscrape/tape -- python examples/quotes-toscrape/agent.py
```

```text
The agent's first 7 steps matched the recording. Recorded steps made: 5 of 5 (repeats count once).
Agent requests: 29 (0 not in replay)
MATCHED: the agent's steps matched the recording; 1 secret field not compared (record or redact with --hash-secrets to compare them)
```

(Status lines trimmed.) You'll also see `tape seal not checked (no key)`. The example's key isn't shipped (a key never travels with its tape), so trumanflow can't confirm this tape wasn't edited. Tapes you record are checked. The login password isn't compared either, and the last line says so: with `--fail-on any` or `--strict` this run would fail for that reason alone. The CI recipe below doesn't; see "Typed secrets" below.

Now run an agent that forgets to log in:

```bash
trumanflow run examples/quotes-toscrape/tape -- python examples/quotes-toscrape/agent.py --skip-login
```

```text
The agent's first step matched the recording. Recorded steps made: 2 of 5 (repeats count once).
Agent requests: 11 (0 not in replay)
FIRST DIVERGENCE at agent step 2 (GET https://quotes.toscrape.com/page/2/): skipped recorded step GET https://quotes.toscrape.com/login
MISSED (3): recorded steps the agent never made
   GET    https://quotes.toscrape.com/login
   POST   https://quotes.toscrape.com/login
   GET    https://quotes.toscrape.com/logout
DIVERGED at agent step 2 (exit 0: --fail-on is none)
```

It exits 0, because divergence is information until you say otherwise. Add `--fail-on any` and the same run exits 1.

## Record your own flow

```bash
trumanflow record checkout --start-url https://staging.example.com/
```

Chrome opens with a fresh, throwaway profile. Click through the flow, then press Ctrl+C or close Chrome. You get `tapes/checkout/`, which contains:
- `tape.har`: the redacted recording;
- `trumanflow.json`: what was recorded, the completeness check, what was redacted, and the scan result.

The raw log, Chrome's NetLog and the profile are deleted unless you pass `--keep-raw`. The tape's key, which lets trumanflow compare the values redaction hid, is written outside the tape, to `~/.trumanflow/keys/<tape_id>.key`.

```text
NetLog requests:    27
Logger requests:    28  (+1 data:/blob:/about: never on the network)
Matched:            21
NetLog only:        6
       6  browser-initiated (no page origin: component updates, safe browsing, prefetch, time sync)
       0  UNEXPLAINED
Logger only:        7
       7  served from Blink memory cache (never reaches the network stack)
       0  UNEXPLAINED
Bodies: 22 fetched, 5 recovered from NetLog, 0 pings/preflights (no body), 0 lost
COMPLETE: every difference is explained
```

**How the completeness check works.** trumanflow records twice:
- once through the DevTools Protocol, with every target auto-attached and paused until logging is on, so even a popup's first request is caught;
- once through Chrome's own NetLog.

It then compares the two. A difference with a known reason, such as Chrome's own background traffic, is listed as explained; any other is reported as UNEXPLAINED. Requests the page sent that only NetLog saw, like a beacon sent as the page was leaving, are written onto the tape, listed under "Added to the tape from NetLog". A response the logger saved without a body is recovered from NetLog, or counted as lost.

| Option | What it does |
|---|---|
| `--attach PORT` | Record a Chrome you started yourself with `--remote-debugging-port=PORT --user-data-dir=<folder>` (since Chrome 136 the port is ignored on your default profile). No NetLog, so no completeness check. |
| `--keep-field NAME` | A request field whose value isn't secret: kept readable everywhere. |
| `--redact-field NAME` | A field whose value is secret: hidden everywhere. |
| `--hash-secrets` | Also hash password, otp, pin, cvv and cvc fields, so they can be compared. Off by default: a hash of a short secret invites guessing. |
| `--key-file PATH` | Where to write the key (default `~/.trumanflow/keys/<tape_id>.key`). |
| `--headless` | Record without showing Chrome. |
| `--no-redact` | Keep every secret. Don't. |

> [!WARNING]
> **Redaction is best effort.** It hides what its rules can find, and it can't prove a tape is clean. Known gaps are listed below.
>
> **Recordings hold secrets.** A recording of a logged-in session contains session cookies, tokens and whatever you typed.
>
> **What redaction does.** Request values fall into three classes:
> - **Secret:** cookies, auth headers, values of credential-named fields (password, token, secret, api_key, session, otp, pin, card, ...), a random-looking token or a code of 6+ digits in the URL path after `/reset/`, `/verify/`, `/auth/` and the like (a word like `/reset/password` stays), fragments, an OAuth authorization code (in a query, a redirect, a fragment, or a `form_post` form or body), and anything with a known secret shape (API keys and tokens for 13 providers (OpenAI, Anthropic, Stripe, GitHub, GitLab, Slack, AWS, Google, Azure, Hugging Face, npm, SendGrid, Twilio), JWTs, PEM keys, cards, emails, phone numbers including `+44 …` international ones). Replaced everywhere in the tape, also where a page shows them back HTML-escaped, JSON-escaped or URL-encoded.
> - **A personal value you typed** (a field named name, address, city, user, code, ...) **or a value in any other field** (a search box posted as a form, a message): replaced in that request only, and compared through the tape's key. Where the site shows it back, it stays readable: the replayed page still says "Hotels in Boston".
> - **A value you typed into a query string** (`?q=laptop`): kept as is.
>
> Responses are searched too: secret-named JSON keys, HTML attributes and inputs, and JS settings.
>
> **What it misses:**
> - M1. Personal data in page text that no pattern matches, such as "Welcome back, Jane".
> - M2. Secrets split across HTML tags.
> - M3. Field names in other languages beyond a short built-in list.
> - M4. Secrets inside binary bodies, uploaded files, or base64 or compressed blobs.
> - M5. Secrets under 12 characters and under 3 bits per character, with no telling name and no known shape.
> - M6. Search terms and other values you type into query strings or unclassified fields, wherever the site shows them back.
> - M7. Writes sent by `sendBeacon` or `keepalive` on unload: they're replayed, but not checked.
> - M8. Personal values you type into a form (a name, an address, a city) are hidden in the request, but can still appear in page text and URLs that show them back.
> - M9. A secret number written back with thousands separators (an OTP of 472913 shown as `472,913`) stays readable. Matching grouped numbers in text would also rewrite prices and counts.
>
> **What to do:**
> - Record with test accounts.
> - Run `trumanflow scan`: a second, independent look, with detectors of its own. It can't prove a tape is clean.
> - Read a tape before you share it.
> - Never commit a tape of a real account. The repo's `.gitignore` already leaves out `tapes/`.

## Test your agent against it

**Browser agents.** `trumanflow run` starts a headless Chrome that answers from the tape, runs your agent with these variables set, and prints the report:

| Variable | Value |
|---|---|
| `TRUMANFLOW_CDP_URL` | `http://127.0.0.1:<port>` |
| `TRUMANFLOW_WS_ENDPOINT` | the browser's WebSocket URL |
| `TRUMANFLOW_START_URL` | where the recording started |

```bash
trumanflow run tapes/checkout --report report.json -- python my_agent.py
```

Connect your agent to that browser.

Playwright (Python):

```python
browser = playwright.chromium.connect_over_cdp(os.environ["TRUMANFLOW_CDP_URL"])
page = browser.contexts[0].pages[0]
page.goto(os.environ["TRUMANFLOW_START_URL"])
```

Puppeteer:

```js
const browser = await puppeteer.connect({ browserURL: process.env.TRUMANFLOW_CDP_URL });
```

browser-use, Stagehand and other frameworks accept a CDP URL as well; see their docs for the option name.

**Your own Chrome or a long session.** `trumanflow browser tapes/checkout` opens a visible Chrome on the replay and prints its CDP endpoint. Ctrl+C ends the session and prints the report.

**Agents that bring their own browser.** Use `--attach PORT` to replay inside the agent's Chrome. Start that Chrome with `--remote-debugging-port=PORT --user-data-dir=<folder>`: since Chrome 136 the port is ignored on your default profile.

> [!WARNING]
> With `--attach`, DNS stays on in that Chrome: start it with `--host-resolver-rules="MAP * ~NOTFOUND"` to turn it off. WebRTC and page prefetching are only off in a Chrome trumanflow starts, because they're closed by profile preferences. So in an attached Chrome, WebSockets, WebRTC and speculation-rules prefetch can reach the real site, and once the replay stops that Chrome is back on the real network. Let trumanflow start Chrome when that matters.

**Claude and other MCP clients.** Start the replay on a known port and point [chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) at it:

```bash
trumanflow browser tapes/checkout --port 9333
# MCP server command: npx chrome-devtools-mcp@latest --browser-url=http://127.0.0.1:9333
```

**API agents.** `trumanflow serve tapes/api-flow --port 8787` serves the recorded origin at `http://127.0.0.1:8787`:
- other recorded origins are under `/_tf/<host>/`;
- recorded URLs in responses, including protocol-relative `//host/` ones, are rewritten to the local server, so an agent that follows links stays inside the replay.

`trumanflow run --mode http` sets `TRUMANFLOW_BASE_URL` for you.

## The report

The report leads with the **first divergence**: the first agent step that differs from the recording.

| Kind | Meaning |
|---|---|
| `missed` | A recorded step the agent never made. If the agent skipped ahead past it, the divergence is at that step. |
| `off-script` | An agent step the tape can't answer: `unknown-path`, `method`, `query` (with the closest recorded URL), or `values` (only with `--strict`) |
| `values` | The agent sent different values in a body field or a hidden path segment, or left out a field the recording sent on a write (one the recording sent empty, `null`, `""`, `[]` or `{}`, may be left out) |
| `fields` | The agent sent different field names |
| `query` | Only with `--loose-query`: served the closest recording, but the query differs |
| `order` | The agent made a step before one that comes first in the recording |
| `folded` | An agent read that isn't on the tape was folded as a prefix of a value on the tape it read in the same chain (see "Chains" below). `any` includes it; the CI recipe below doesn't |
| `secrets` | A write step whose password, PIN, OTP or card-code field wasn't compared, because the tape doesn't hash typed secrets unless recorded or redacted with `--hash-secrets`. The report lists them under `secrets_not_compared` and the last line counts them, so a wrong secret is never a silent pass. `any` and `--strict` include it; the CI recipe below doesn't |
| `ended-early` | No step diverged, but the agent stopped before the recorded flow ended |

**What a step is.** Page loads, XHR, Fetch and EventSource requests, and any non-GET except OPTIONS. Images, scripts and styles aren't steps. Neither is **background**: beacons, requests that only NetLog saw, and URLs matching `--background REGEX`. A background request that isn't on the tape gets a 204, and the report lists it. `--background` takes a URL out of every check (never a step, never off-script, never folded), so use it for analytics and for suggestion endpoints whose answers don't drive the agent's next action, never for a record lookup.
- **Repeats** of one request (polling) are one step.
- **Chains** are GET or HEAD requests to one path where one query parameter changes, each within 2 s of the last, like autocomplete. Reads to other paths in between (a poll) don't break a chain, and neither does a write to another origin (an analytics POST while you type); a write to the same origin or a cleared box ends it. Writes never fold. On the recording, only a *typing* chain folds to its last member, so an agent that fills the search box at once matches a person who typed it. The person's typing is forgiven generously: a typing chain has 3 or more values, and each grows or shrinks the last (typing, backspace, paste), inserts or deletes one character (a mid-word fix), or composes through an input method: up to 12 trailing letters of Latin, kana or Hangul turning into what they compose into (`らp` → `らっ`, `とうきょう` → `東京`). Kana turns into kanji, or into the other kana with the same sounds (`らっぷ` → `ラップ`, half width too); `さとみ` → `さとう` is another name, not typing. Korean is compared key by key, so composing in place (`김ㅊ` → `김치`, `전호` → `전화`, `만` → `많`) and deleting a letter (`깁` → `기`) are typing like any other key. Only the last step may convert a longer run outright (`nihao` → `你好`, `iphone kesu` → `iphone ケース`), and only into Han, kana or Hangul. Replacing one finished word with another, in any script (`김` → `박`, `山田` → `田中`), isn't typing. An empty value (a cleared box) ends the chain, and can start the next one. A personal-named box (`?city=`, `?name=`) types exactly like `?q=`: the typing steps are worked out from the real values, at redaction on your side (stored per request as `_tfChain`, which holds no value) and in memory on the agent's, and the report still prints them hidden. Chains are always built at run time, with the run's `--ignore-param` and `--background`. Anything else is compared one by one: a page that loads `?id=1`, `?id=2`, `?id=3` needs all three, and so does a cursor poll (`?since=1000`, `?since=1001`, ...).
- **An agent read that isn't on the tape** folds only as a proper prefix of a value on the tape that the agent read in the same chain: `l`, `la`, `lap` before `laptop`, in any order, the empty value only first (a cleared box before typing). The chain needs 3 or more reads, or 2 within 100 ms where the first is the value minus its last character (a two-event fill, `lapto` then `laptop`, either order). That's how `fill` sends a lookup in chrome-devtools-mcp, browser-use, Playwright and Stagehand: growing prefixes, or the whole value. Everything else not on the tape is `off-script`: an agent's typo and its fix, a deleted branch (`id=4, 41, 4`), a substitution, an input-method step (`nihao`, then `你好`). An abandoned longer value doesn't stop the prefixes of the right one folding (`laptop pro 14`, then `laptop`). The report lists every folded read under `folded`, the last line counts them, and unless `folded` is in `--fail-on`, stderr says how to fail on them.
- **Order** comes from the recording's timings: a step is before another only if it finished before the other started. Requests that overlapped can come in any order, and so can repeated ones (polling), whose position a timer sets.

**Values.** A redacted tape doesn't hold the values you typed. It holds keyed hashes of them (HMAC-SHA256, 64 bits), and the key lives outside the tape. trumanflow looks for the key in `--key-file`, then `TRUMANFLOW_KEY` (64 hex characters), then `~/.trumanflow/keys/<tape_id>.key`, and uses the one that verifies the tape's seal. A new tape from `record` or `redact` is sealed with the first of those that's there (with `TRUMANFLOW_KEY` set, no new key is written); resealing a tape keeps the tape's own key when a key you hold (`--key-file`, `TRUMANFLOW_KEY` or the default key) verifies its seal, since its hashes need it. Resealed with any other key (a new or different `--key-file`, or when none you hold verifies the seal), its value hashes are dropped, `redact` says so, and a run that needs values exits 2 rather than skip them. A tape folder and its `tape.har` passed by path are the same tape: the `trumanflow.json` beside it counts. Without it, the values redaction hid aren't compared, and the last line says `values not checked (no key)`. `trumanflow key TAPE` prints the key, for a CI secret.

**Typed secrets aren't compared by default.** A tape doesn't keep a hash of a password, PIN, OTP or card code, because a hash of a short secret can be guessed by anyone who has the tape and its key. On a write, those fields are listed under `secrets_not_compared`, and the last line counts them. To compare them, record or redact with `--hash-secrets`. To fail CI when any are skipped, add `secrets` to `--fail-on`; `any` and `--strict` include it, so with them a login recorded without `--hash-secrets` never passes.
- **The seal.** `record` and `redact` seal every tape they write, `--no-redact` tapes too, with the tape's key: an HMAC over the whole tape (every request, response header, status, redirect and trumanflow mark, and the start URL in `trumanflow.json`) except a short list of fields that can't change which requests are steps or how they're matched: response body text and its encoding, sizes, WebSocket message data, comments, and the HAR's `creator`, `browser` and `pages`. You may edit a tape by hand: fixing a response's text, reordering entries or removing an image nothing needs keeps the seal. Any other edit breaks it, as does changing or adding a request or removing a step. With the key and a seal that no longer matches, everything the tape itself asserts is off: nothing folds, nothing counts as generated by the tape's marks, and no value is compared or listed (trumanflow's own rules, such as cache-buster names, and your options still apply). stderr and the last line say so, and a tape that can't be trusted gives no verdict: any `--fail-on` other than `none`, or `--strict`, exits 2. A tape with any trace of trumanflow (a `_tf…` field, a placeholder, or a `trumanflow.json` trumanflow wrote beside it, even when you pass the `tape.har` itself) but no seal counts as changed. `trumanflow redact` on the edited tape seals it again, keeping what it can trust. Without the key, the seal can't be checked, and stderr says `tape seal not checked (no key)`.
- Numbers compare as decimals (`25.00` equals `25`), `true` equals `"true"`, and strings compare exactly after Unicode normalisation.
- **Generated values aren't compared**, when the client made them up (they weren't in an earlier response):
  - in query strings: cache-busters (`_`, `t`, `ts`, ...) and tracking parameters (`utm_*`, `gclid`, ...);
  - in bodies: `request_id`, and `nonce` and OAuth's `state`, `code_verifier` and `code_challenge` when the value looks random (16+ random characters, or 8+ with both letters and digits), so an address form's `state` of "CA" is still compared;
  - anywhere: times within 10 minutes of the request;
  - in writes, UUIDs only under a client-id name (`idempotency_key`, `request_id`, `trace_id`, `correlation_id`, `nonce`, ...), and `Math.random()` decimals only under a random name (`r`, `rand`, `random`, `nonce`, `cb`, `_`);
  - in GET and HEAD query strings: UUIDs, `Math.random()` decimals and long random strings, like an OAuth `state`.

  Everything else is compared: a field named `time` in a booking, a slot later today, a wallet address, gift code, crypto amount or pasted invoice id you typed, and a recipient id or date the site showed you. On a write, when in doubt, trumanflow compares: the report names the field, and `--ignore-field NAME` clears it if it's noise. A JSON key with a dot in it is one field, printed as `["shipping.zone"]`; `--ignore-field`, `--keep-field` and `--redact-field` also take it as `[shipping.zone]`. `--keep-field shipping.zone` keeps only the nested `{"shipping": {"zone": ...}}`, and `--keep-field [shipping.zone]` only the literal key.
- **The query must match**, in any order, except for ignored and generated parameters. A repeated parameter (`?tag=red&tag=blue`) matches its values in any order too, and a path's percent-escapes match in either case (`%2f` is `%2F`). Otherwise the request is `not in replay`, with the closest recorded URL. `--loose-query` serves the closest recording instead and reports the difference.

**Exit codes for `run`**, the first that applies:

| Code | Meaning |
|---|---|
| 3 | The replay itself failed (a request got a 502 replay error), or trumanflow hit an internal error. The result can't be trusted. |
| 1 | A kind you listed in `--fail-on` occurred |
| 2 | The agent exited non-zero or timed out, or a usage or input error. `--fail-on values`, `--fail-on any` and `--strict` without a key are usage errors. |
| 0 | Otherwise |

The last line is always one of `MATCHED: ...`, `DIVERGED at agent step N (exit 0: --fail-on is none)` or `FAILED: diverged on KINDS (--fail-on LIST)`. Notes can follow it, after a semicolon: `N reads folded as typing`, `N write bodies not compared (binary or unreadable)`, `N secret fields not compared (…)`, `values not checked (no key)`, or the seal note. `verdict` describes the path; `exit_code` and `failed_on` decide pass or fail. So a run whose only finding is folded reads has `verdict: matched`, and exits 1 under `--fail-on folded` or `any`. `--latency recorded` answers each request after its recorded time (capped at 10 s), for pages whose behaviour depends on timing, like infinite scroll.

**In CI**, for a fixed flow:

```bash
TRUMANFLOW_KEY=${{ secrets.TRUMANFLOW_KEY }} \
  trumanflow run tapes/checkout --fail-on missed,off-script,values --report report.json -- python my_agent.py
```

If your agent could read other users' records through a lookup, or shouldn't type into lookups, add `folded`: `--fail-on missed,off-script,values,folded`. The recipe doesn't fail on uncompared password, PIN, OTP or card-code fields; add `secrets` if it should.

## Replay HAR files you already have

A tape is a HAR 1.2 file, so trumanflow can replay HAR files you already have.
- **Supported sources:** Chrome DevTools' "Save all as HAR", and Playwright's `recordHar`. With `content: "attach"`, `redact` copies the attached bodies into the tape and redacts them.
- **Redact first:** run `trumanflow redact` on the HAR before replaying or sharing it.
- **No completeness check:** that needs a trumanflow recording.

```bash
trumanflow redact ~/Downloads/staging.example.com.har tapes/from-devtools
trumanflow run tapes/from-devtools -- python my_agent.py
```

## How replay works

**Browser replay** uses the DevTools Protocol's `Fetch` domain:
- every request from every tab, popup, iframe and worker is paused and answered from the tape. A second, browser-level interception catches what no page sees first: tabs and browser contexts an agent opens over CDP, and service-worker and shared-worker scripts;
- no proxy and no certificates: the page sees its real `https://` URLs and real cookies;
- a request that isn't on the tape gets `404 not in replay` (a background one gets 204), and the report lists it;
- if a recorded response can't be replayed, the page gets a `502` that says why, and the run ends with a list of replay errors;
- `--passthrough` lets unknown requests go out instead.

**Safety, in a Chrome trumanflow starts** (`run` and `browser`, without `--passthrough`): no request from the page, or from anything it opens, reaches any host, recorded or not. That includes WebSockets, WebRTC, preconnects, speculation-rules prefetch, IP literals and localhost, such as a dev server that's still running. Chrome's own background traffic can't resolve names, because DNS is off. Two locks back up the interception:
- DNS is off for every name, localhost included;
- every connection goes to a proxy that drops it. The proxy is a local port trumanflow opens for that run, the only port the replay Chrome can reach; it accepts and closes every connection.

Chrome is closed before the replay lets go of it. With `--attach` none of this applies: see the warning above.

## Limits

- **A replay is a recording, not a backend.** It can only answer what was recorded. If the agent takes a path the person never did, it gets "not in replay". That's often the signal you want, but it also means a tape needs re-recording when the site changes. See "When not to use this".
- **Live-only responses** don't change. Server-generated ids, times and random values replay exactly as recorded.
- **WebSockets** are recorded but not replayed. In a Chrome trumanflow starts they're blocked, and the report lists each one.
- **A dedicated worker started from a script URL** (`new Worker('/w.js')`) isn't recorded correctly yet: its script is saved without a response, and the completeness check doesn't flag it. In replay the script gets "not in replay", the worker never runs, and an agent that did every step can get DIVERGED, with the worker's own requests listed as missed. A worker started from a `blob:` URL is recorded and replayed correctly. Shared and module workers started from a URL aren't checked yet.
- **Timing.** The replay answers at once unless you pass `--latency recorded`.
- **Typing.** trumanflow forgives keystrokes the *person* typed on the recording, including typos and input methods. On your *agent's* side it forgives only lookups sent while typing straight through, each one the start of a later value that's on the tape. An agent that deletes, corrects or composes text in a lookup gets off-script reads; a model that corrects text with Backspace or select-all (`press_key`, `send_keys`) does too. None of the agent tools we checked uses CDP's input-method calls; a pixel-level computer-use agent typing through the operating system's input method would get off-script reads. A person who typed only two characters gets each request compared. An agent's chain of prefixes (`sku=1`, `12`, `123`) still folds, because the network can't tell typing `123` from reading items 1, 12 and 123; the last value is always compared, writes never fold, and the report lists each folded read. Reads that look like typing are folded. If your agent shouldn't be typing into lookups, or could read other users' records, add `folded` to `--fail-on`.
- **Fully escaped echoes in very large bodies.** A hidden value is found however a page escapes it (percent-encoding in any case or depth, HTML entities, JS and JSON escapes). An echo that escapes even its plain letters and digits more than once (`%2541%256E%256E`) is found only in bodies under 16 MB: in a larger body, one layer of escaping is always undone, and more only if part of a hidden value appears unescaped.
- **Short typed values under double escaping.** A token-like secret is found under up to 5 layers of escaping; a short or word-like value (a typed password such as `correct horse`) under one layer only, so ordinary words in escaped text aren't rewritten.
- **A hidden URL value runs to the next word break.** When `Ann` is hidden from a link, `?name=Ann-Marie` is written `?name=tfredacted-field-1-Marie`: a value is hidden wherever no letter or digit continues it, so it's over-hidden rather than left in plain text.
- **Numbers written back with thousands separators.** A secret number (an OTP, a PIN) is hidden wherever it's written back, in any number format (`472913.0`, `4.72913E5`), except with thousands separators: `472,913` stays readable. Matching grouped numbers in free text would also rewrite prices and counts, so trumanflow doesn't.
- **Input methods, on the recording.** Latin-to-any-script input (pinyin, romaji, Cangjie typed as letters), Hangul and Japanese kana are recognised as the person's typing. Other composing input isn't: Zhuyin (Bopomofo) and Vietnamese Telex or VNI keystrokes on the recording are each a required step, so an agent that fills the box at once gets `missed` for them.
- **Polling with a cursor.** A recorded poll whose cursor changes every time (`?since=1000`, `?since=1001`, ...) isn't typing, so every poll is a step, and an agent that polls fewer times gets `missed`. For a polling endpoint, pass `--ignore-param <cursor>` (here `--ignore-param since`): the polls become repeats of one request, one step, answered in recorded order.
- **Same-origin analytics.** A write to the site's own origin between keystrokes (an analytics or logging POST) ends an autocomplete chain, so an agent that fills the box at once can get `missed`. Name those URLs with `--background REGEX`: background requests are never steps.
- **Chrome and Chromium only**, on macOS and Linux.
- **Redaction is best effort and pattern-based.** See the warning above.
- **Nested names reach one level.** A value is read by its own name, by two-word names however they're split (`api.key`, `Access Key`) and by its direct parent: `user[password]`, `secret[key]`, `session.id` and `reg[plainPassword][first]` are credentials, looking past wrapper names such as `data` and `attributes`. Deeper levels aren't, except inside a `credentials` or `secrets` object. A value that only describes the credential (`otp.channel`, `auth.provider`, `token.type`) stays readable and compared. Under a `session`, `auth` or `card` object only an id-like value (`id`, `key`, `token`, a card's number and code) is a credential, so a session's theme or a card's expiry year isn't hidden across the tape. Hiding and comparing are separate: a typed secret (a password, PIN, OTP or CVV, or a `new`/`first`/`value` field directly under one) isn't compared without `--hash-secrets`, but any other field under such an object (an id, an amount, a destination) is compared as usual.
- **Where secret names are read in responses.** Credential and `--redact-field` names are read in JSON (JSON bodies, JSON script blocks, `data-` attributes, NDJSON lines), HTML `input` values, `meta` content and `data-` attributes, and JS assignments and object literals with plain or quoted keys. In XML responses an element is read by its own name (`<password>…</password>`, not `<password><new>…</new></password>`), and a named `textarea`'s text is read in HTML. XML request bodies, a nested XML element and a JS key that contains a space aren't read; a value there is hidden only if it's also in a request or matches a key pattern. `--redact-field user.notes` reaches JSON and JS paths; a flat `data-notes` attribute needs the bare name, `--redact-field notes`.
- **`--redact-field` is global.** The field's value is hidden wherever it appears in the tape, including URLs and page text. A common name (`--redact-field id`, `--redact-field name`) therefore hides every value of that name across the tape, so name the field by its path (`--redact-field user.notes`) when you can.
- **CAPTCHAs.** trumanflow doesn't solve CAPTCHAs or get around bot detection, and it isn't built to. Recording uses an ordinary Chrome driven by a person, and replay never talks to the real site.

## How it compares

| Tool | Good for | Difference |
|---|---|---|
| Playwright `routeFromHAR` | Playwright test suites | trumanflow works with any CDP agent and covers the whole browser, including a popup's first request. It also redacts, checks completeness, and reports the first divergence. |
| mitmproxy `--server-replay` | Proxy-level replay of anything | trumanflow needs no CA certificate and sees inside the browser (tabs, workers, a completeness check against Chrome's network log). |
| Chromium WebPageReplay | Page-load performance benchmarks | trumanflow is built for logged-in, multi-step flows and agent checks. |
| VCR.py, Polly.js, nock | HTTP clients in one language | trumanflow covers browsers and works from any language. |
| LLM-call replayers (cassette, pytest-agentreplay, …) | Replaying the model's calls | Complementary: they replay the model and trumanflow replays the website. Use both for an agent test that touches neither the model provider nor the website. |

## Commands

| Command | What it does |
|---|---|
| `trumanflow record NAME` | Record a flow into `tapes/NAME/`. |
| `trumanflow run TAPE -- CMD` | Run an agent against the replay and report the first divergence. `--fail-on KINDS` sets what exits 1. |
| `trumanflow browser TAPE` | Open Chrome on the replay. |
| `trumanflow serve TAPE` | Start an HTTP replay server for API agents. |
| `trumanflow check TAPE` | Show the completeness check. Exits 1 on gaps or lost bodies. |
| `trumanflow scan TAPE` | A second, independent look for anything that still looks secret. `--min-severity low\|medium\|high` (default medium), `--allow REGEX`. Exits 1 if it finds something. |
| `trumanflow redact HAR OUT` | Turn any HAR into a redacted tape. |
| `trumanflow key TAPE` | Print a tape's key, for a CI secret. |

`trumanflow <command> --help` lists every option. `--debug` shows tracebacks. No command exits 1 because of a crash: input and usage errors exit 2, internal errors exit 3.

## Development

```bash
pip install -e ".[dev]"
pytest -q        # unit tests, plus end-to-end record/replay in headless Chrome when Chrome is installed
ruff check .
```

Before a release, two longer checks run the real CLI end to end:
- `python scripts/cli_matrix.py /tmp/tf-matrix` runs every command and flag.
- `python scripts/mcp_pairing.py /tmp/tf-mcp` drives a replay through chrome-devtools-mcp, the way Claude would. It needs Node.

The end-to-end tests record local demo sites and replay them to scripted agents: a shop with a CSRF login, a session cookie, a JSON API, a popup and an iframe; pages with unload beacons, concurrent requests and timing-dependent loads; and a page that tries every way out of the replay.

## License

MIT, © 2026 Woq. The example tape in `examples/quotes-toscrape/` holds pages from a third-party sandbox site and isn't covered by this licence; see its README.
