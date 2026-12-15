# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-17

### Changed

- The README's Limits now say that a dedicated worker started from a script URL (`new Worker('/w.js')`) isn't recorded correctly yet: its script is saved without a response, so its replay can report DIVERGED for an agent that did every step. Workers started from a `blob:` URL are fine. 0.1.0 had the same limit without saying so.

### Fixed

- A headless Chrome that trumanflow starts, and a replay Chrome without `--passthrough`, show no info bars. Chrome for Testing's banner and the warning Chrome shows for `--no-sandbox` (which trumanflow adds on Linux CI and when running as root, as in Docker) each took about 56 px off the page. Record and replay then laid pages out at different heights. On the example tape the footer covered the login button, so a real click (the README's Playwright snippet) never landed on Linux CI. A visible `trumanflow record` keeps its bars, so the person recording still sees the `--no-sandbox` warning. A visible `browser --passthrough` is unchanged from 0.1.0.
- A popup opened without an opener (a plain `target=_blank` link, `rel=noopener` or `rel=noreferrer`, or `window.open` with `noopener`) starts at once in record and replay. In 0.1.0 it waited about 30 s in replay and about 60 s in record before its first request, so an agent's popup wait could time out first. If a recording stopped in that time, the recorder missed the popup's first request: with `record`'s own Chrome the completeness check flagged it as a gap and recovered it from NetLog, and with `record --attach` it was lost without a warning. trumanflow now writes every setup command to each new tab, frame or worker before letting it run and waits at most 2 s for the replies.
- The Linux CI job runs the whole test suite again. 0.1.0 skipped five tests there: the two Playwright ones above, a viewport test, and two redaction tests whose scripted recording left a page before it had finished loading.

## [0.1.0] - 2026-12-11

First release.

### Added

**Record**
- `trumanflow record` records every network call in every tab, popup, iframe and worker over the Chrome DevTools Protocol, compares the recording with Chrome's own network log and reports anything it can't explain, and recovers bodies the page threw away before they could be read.
- It writes a tape: a HAR 1.2 file and `trumanflow.json`, redacted and sealed. `trumanflow redact` makes a tape from any HAR (DevTools, Playwright), and `trumanflow check` reports a tape's completeness.

**Replay**
- `trumanflow browser` answers every request in a Chrome from the tape through CDP `Fetch` interception: no proxy and no certificates. `--attach` replays inside an agent's own Chrome. `trumanflow serve` is an HTTP replay for API agents.
- A Chrome that trumanflow starts uses a throwaway profile that never asks the operating system's keychain (no macOS "Keychain Not Found" dialog to hang a run), and has DNS blocked, and its requests are answered from the tape. The README says what an `--attach` or `--passthrough` run allows.
- The query must match: a page that wasn't recorded is "not in replay", with the closest recorded URL. `--loose-query` serves the closest recording and reports it.
- `--latency recorded` answers each request after its recorded time.

**Report and `--fail-on`**
- `trumanflow run TAPE -- COMMAND` runs an agent against the replay and leads with the first divergence: the first agent step that differs from the recording, and why (`missed`, `off-script`, `values`, `fields`, `query`, `order`, or `ended-early`).
- `--fail-on KINDS` decides what fails CI, and the default is `none`. Kinds: `missed`, `off-script`, `values`, `fields`, `query`, `order`, `folded`, `secrets`, or `any`.
- Exit codes, the first that applies: 3 a replay or internal error; 1 a `--fail-on` kind occurred; 2 the agent failed, or a usage or input error; 0 otherwise. No command exits 1 because of a crash.
- What counts as a step: repeats are one step; beacons and background requests are never steps; autocomplete and cursor-polling chains need only their last member; an agent typing straight into a lookup folds as typing, and the report lists every folded read.
- A write body that isn't form, JSON or multipart (XML, plain text), on either side, is compared whole; when the tape's copy holds hidden values it's listed as not compared, never passed silently. Uploaded files are compared by contents. A binary or compressed body, or one the browser couldn't read, is listed under `bodies_not_compared` and counted on the last line. On a write, a field the recording sent that the agent left out is a `values` difference, unless the recording sent it empty (`null`, `""`, `[]`, `{}`), as clients that drop empty fields do, and an extra array member, empty or not, is a difference; a field the run wouldn't compare anyway (`--ignore-field`, generated) doesn't count when it's left out. A JSON body that sends a key twice where the recording sent it once isn't the recorded write, and a method-override header to PUT, PATCH or DELETE is the method matched.
- A JSON report (`--report`) with every missed step, off-script request, value and field difference, folded read, and skipped value with its reason.

**Values and the seal**
- A tape doesn't hold the values you typed: it holds keyed hashes of them (HMAC-SHA256), and the key lives outside the tape (`~/.trumanflow/keys/`, `--key-file` or `TRUMANFLOW_KEY`). Values the client made up (ids, times, nonces) aren't compared.
- Typed secrets (passwords, PINs, OTPs, card codes) aren't hashed unless you record or redact with `--hash-secrets`, and never count as generated values, whatever their shape. On a write, the ones that weren't compared are listed under `secrets_not_compared` and counted on the last line, and `--fail-on secrets` fails on them.
- Every tape is sealed with its key. An edited tape, or one with trumanflow's marks but no valid seal, is reported, its own marks are ignored, and a run that needs a verdict exits 2.

**Redaction and `scan`**
- Redaction is on by default and best effort. Secrets (cookies, auth headers, credential-named fields in any nesting, tokens, API keys, JWTs, private keys, cards) are replaced everywhere, including their escaped and encoded echoes. Other typed values are hidden in their own request and compared by keyed hash. The README lists what it misses.
- `trumanflow scan` is a second, independent look at a tape or HAR, with detectors of its own and severities.

**Example**
- An offline tape of quotes.toscrape.com and a scripted stand-in agent, for the quick start.
