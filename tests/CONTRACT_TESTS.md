# Contract tests: acceptance criteria to tests

trumanflow 0.1.0 contract, decided on woqsi/ops#55 on 7 Dec 2026: `oss/sprints/trumanflow-0.1.0/PRODUCT.md`,
"Final acceptance criteria" (41). Written by QA (woqsi/ops#57) from the contract only.

```bash
pytest tests/test_contract_*.py -q -rfE            # needs Chrome; about 10 minutes
TF_SLOW=1 pytest tests/test_contract_*.py -q -rfE  # adds AC 17 x20 and probe 19 (localhost tape)
```

How the tests run:
- **Through the CLI only:** `record` with `--headless` and Ctrl+C, then `run`, `redact`, `scan`, `check` and `key`. The tests check exit codes, the report and `trumanflow.json`, so they don't depend on internals.
- **Keys never land in the real home folder.** Tapes are recorded with `--key-file` in a temp dir. The exception is AC 21, which tests the default key path and deletes the key afterwards.
- **No keychain prompts.** On macOS, Chrome starts through `tests/sites/quiet_chrome.sh`, which adds `--use-mock-keychain --password-store=basic`.
- **Planted secrets** are in `tests/sites/leaky.py`. Their labels were frozen in `tests/sites/labels.py` at commit `f8a248b`, before phase 2.

| AC | What | Tests |
|---|---|---|
| 1 | README: banned phrases, safety wording, When not to use this, CI recipe | `test_contract_docs.py::test_ac1_*` |
| 2 | README Playwright snippet passes on the bundled tape | `test_contract_docs.py::test_ac2_*` (needs `pip install playwright`; no browser download) |
| 3 | `--skip-login`, no `--fail-on`: exit 0, diverged, missed at login, final line, stderr hint | `test_contract_report.py::test_ac3_*` |
| 4 | Same with `--fail-on`: exit 1, `missed` in `failed_on` | `test_contract_report.py::test_ac4_*` (see note A) |
| 5 | The $99,999 case: exit 1, `to` and `amount`, first divergence `values`, no raw values | `test_contract_report.py::test_ac5_*` |
| 6 | No key: value flags exit 2 naming `TRUMANFLOW_KEY`; otherwise exit 0 and "values not checked (no key)" | `test_contract_report.py::test_ac6_*` |
| 7 | `--strict`: off-script, reason `values` | `test_contract_report.py::test_ac7_*` |
| 8 | Adds B then A: each gets its own answer | `test_contract_report.py::test_ac8_*` |
| 9 | Beacon and keepalive page, identical agent: matched | `test_contract_steps.py::test_ac9_*` |
| 10 | Autocomplete and polling, (a) (b) (c): matched, `folded` > 0 for (b) | `test_contract_steps.py::test_ac10_*` |
| 11 | `page=25`, another term: reason `query`, `closest`; `--loose-query`; browser and HTTP | `test_contract_steps.py::test_ac11_*` |
| 12 | Generated values skipped as `generated`; OAuth page matched | `test_contract_steps.py::test_ac12_*` |
| 13 | Wrong recipient UUID, date +1 day: `values` | `test_contract_steps.py::test_ac13_*` |
| 14 | Canonical comparison: a match and a difference per line | `test_contract_steps.py::test_ac14_*` |
| 15 | CSRF placeholder sent back: no difference | `test_contract_report.py::test_ac15_*`, `test_contract_steps.py::test_ac14_placeholder_*` |
| 16 | First divergence: 6 scripted scenarios | `test_contract_report.py::test_ac16_*` (see note B) |
| 17 | Concurrent XHRs: matched (3 runs by default, 20 with `TF_SLOW=1`) | `test_contract_steps.py::test_ac17_*` |
| 18 | Report fields, no `passed`; sidecar `schema_version`, `tape_id` | `test_contract_report.py::test_ac18_*` |
| 19 | Fault: 502 within 5 s, run continues, exit 3; rejected header: warning, served | `test_contract_report.py::test_ac19_*` |
| 20 | Bad regex, missing `response`, missing tape: exit 2, one line, no traceback; `--debug`; never exit 1 | `test_contract_report.py::test_ac20_*` (8 broken HARs × 5 commands) |
| 21 | `trumanflow key`; `TRUMANFLOW_KEY` on a machine without the file | `test_contract_report.py::test_ac21_*` |
| 22 | Latency page: misses without `--latency recorded`, none with it | `test_contract_steps.py::test_ac22_*` |
| 23 | "laptop" readable; `/product/laptop-pro-14` served; POST body has a placeholder | `test_contract_redaction.py::test_ac23_*` |
| 24 | Covered secrets absent in all 7 forms | `test_contract_redaction.py::test_ac24_*` |
| 25 | The 10 key shapes redacted, and scan reports each on a raw tape | `test_contract_redaction.py::test_ac25_*` |
| 26 | Multipart: parts redacted, compared by hash, renamed parts in `field_differences` | `test_contract_redaction.py::test_ac26_*` |
| 27 | Content-hashed asset replays; reset token redacted, served, compared | `test_contract_redaction.py::test_ac27_*` |
| 28 | Survivors of redaction and scan map to M1–M7 | `test_contract_redaction.py::test_ac28_*` |
| 29 | Playwright `content:"attach"`: inlined, redacted, served | `test_contract_redaction.py::test_ac29_*` |
| 30 | No `_tfValues` for password, otp, pin, cvv, cvc unless `--hash-secrets`; PIN whole-token rule | `test_contract_redaction.py::test_ac30_*` |
| 31 | Scan reports every planted secret in its detector class, on a raw tape | `test_contract_redaction.py::test_ac31_*` |
| 32 | Scan clean on quotes, demo-shop and books tapes; no `operationName`/keep-field flags | `test_contract_scan.py::test_ac32_*` (`tests/fixtures/books-toscrape.har`) |
| 33 | Scan finds key shapes with redaction's patterns emptied; no import of redaction | `test_contract_scan.py::test_ac33_*` |
| 34 | Scan checks every HAR field | `test_contract_scan.py::test_ac34_*` (10 fields) |
| 35 | 19 probes: 0 HTTP hits, 0 UDP, 0 TCP; WebSocket branch A or B | `test_contract_safety.py::test_ac35_*` (probe 19 with `TF_SLOW=1`) |
| 36 | `--attach` warning; README | `test_contract_safety.py::test_ac36_*` |
| 37 | Beacon and keepalive on the tape with `_tfFrom: netlog`, in `added_from_netlog`; SharedWorker page | `test_contract_safety.py::test_ac37_*` |
| 38 | Unread body lost and exit 1; blocked script COMPLETE; status-0 rule | `test_contract_safety.py::test_ac38_*` |
| 39 | HTTP replay rewrites `//host/path` | `test_contract_safety.py::test_ac39_*` |
| 40 | WebSocket report line | `test_contract_safety.py::test_ac40_*` |
| 41 | Workflow file (static): Linux and macOS, pinned Chrome for Testing, whole suite, CLI matrix | `test_contract_docs.py::test_ac41_*`. The Linux Docker run is the gate's. |

## Notes for the coordinator: places where the contract reads two ways

**A. AC 4 against AC 6.**
- AC 4 says `--fail-on any` gives exit 1 on the bundled quotes tape.
- That tape has no key, and AC 6 says `--fail-on any` without a key exits 2.

The suite tests both readings:
- `test_ac4_skip_login_with_fail_on_any_exits_1` uses the non-value kinds and expects 1.
- `test_ac4_literal_fail_on_any_on_a_keyless_tape_is_exit_2_not_1` expects 2.

**B. AC 3's `first_divergence.kind = missed`.**
- The contract's first-divergence definition has no `missed` kind. It can be off-script, `values`, `fields`, `query`, `order` or `ended-early`.
- The skip-login agent goes on to `/page/2/` while the login steps are unmade. Under the definition, that's `order` at agent step 2.

The test follows AC 3's wording (`missed`, with `expected` = the login step). One of the two needs to change.

**C. AC 16's `ended-early`.**
- The contract doesn't say what `agent_step` holds for `ended-early`.
- The test checks only `kind`, `expected` and `steps_matched_before`.

## Amendment A1 (woqsi/ops#55, comment 7487497098): where the tests check it

| A1 | What changed | Tests |
|---|---|---|
| A1.1 | Only GET and HEAD chains fold | `attack/test_attack_phase2.py::test_p2_01_*` (writes), `::test_a1_1_head_chain_still_folds` |
| A1.2 | Cache-buster names apply to query parameters only | `::test_p2_04_*` |
| A1.3 | The entropy "generated" rule applies only to GET/HEAD query values | `::test_p2_05_*`, `::test_a1_3_*` (a write's query is compared; a GET's still generated) |
| A1.4 | Generated dates and times fall within ±10 min | `::test_p2_06_*`, `::test_a1_4_*` (11 min compared, 5 min generated) |
| A1.5 | The seen-check is case-insensitive for UUID and hex | `::test_p2_07_*` |
| A1.6b | A chain doesn't fold only when its last value repeats an earlier one (replaces A1.6) | `::test_p2_02_*` (1-2-3-4-5-2); AC 10(c) is a hard test again; `::test_a1_6b_gap_*` attacks the accepted 3-4-5-2 gap with a skipped read that changes the next action |
| A1.3d | Write-body name skip also at 8+ characters with letters and digits | `::test_a1_3d_write_body_nonce_thresholds` |
| Interp. 1 | Chains are followed per path; a GET on another path between doesn't break one, a write does | `::test_interp1_*` |
| Interp. 2 | Repeated steps are unordered | `::test_interp2_a_repeated_write_still_has_an_order` (attack: a double-submitted write) |
| A1.7 | Credential names are hidden everywhere; personal names in the request only | `::test_p2_11_*`, `::test_a1_7_*` |
| E.164 | `+`-prefixed phone numbers are redacted | `attack/test_attack_offline.py::test_phone_numbers_in_page_text_are_redacted` |

| A1.3b | Write bodies: `state`, `nonce`, `code_verifier` and `code_challenge` are generated by name; the `Math.random()` shape (`0.` + 10 or more digits) is generated everywhere | `attack/test_attack_phase2.py::test_a1_3b_*`, AC 12 (`/gen` sends `r` in the POST body and `rq` in a GET query) |

| A1.3c | In write bodies the A1.3b name skip applies only to values of 16+ characters at 3.5+ bits per character; `--ignore-field` is unconditional | `::test_a1_3b_state_in_an_address_form_is_data` (a checkout `state` "CA" vs "NY" is compared), `::test_a1_3c_ignore_field_is_unconditional` |

## Amendment A2 (woqsi/ops#55, comment 7493864190): on a write, when in doubt, compare

| A2 | What changed | Tests |
|---|---|---|
| A2.1 | `Math.random()` shape in write bodies is generated only under a generated name | `attack/test_attack_round2.py::test_r2_19_*` (18-decimal amount compared), `attack/test_attack_phase2.py::test_a1_3b_math_random_*` (`r` still generated) |
| A2.2 | A write-body UUID is generated only under a client-id name | `::test_r2_20_*`, `test_attack_phase2.py::test_a2_2_*` (`id` compared; the report suggests `--ignore-field id`); AC 12's `/gen` page now uses `idempotency_key` |
| A2.3 | OAuth `code` is a credential next to `state`/`redirect_uri`, or in a `Location` header | `::test_r2_17_*` |
| A2.4 | A sensitive-segment rewrite only if the segment looks random or has a key shape | `::test_r2_12_*`, `::test_r2_13_*`, `attack/test_attack_round3.py::test_r3_08_*` (numeric one-time codes), `::test_r3_09_*` |
| A2.5 (A1.6c) | A not-on-tape agent chain member folds only in a typing chain (each consecutive pair prefix-related) | `test_attack_phase2.py::test_a1_6b_gap_*` (sku B then A), `::test_p2_02_*` (1-2-3-4-5-2); round 3: paste, IME, mid-word edit, `sku=1`→`sku=12`, an empty-box bridge (`test_attack_round3.py::test_r3_03`–`07`) |
| A2.6 | Only repeated GET/HEAD steps are unordered | `test_attack_phase2.py::test_interp2_*` |
| A2.7 | A cross-origin write doesn't break a same-origin chain | `::test_r2_18_*` |

**Round-2 `order` flake, pinned:**
- **Cause:** `startedDateTime` is written truncated to the millisecond, and a local write takes under 1 ms.
- **Measured:** 2 of 12 recordings of `/seq` (two awaited writes) looked overlapping, so they were unordered.
- **Tests:** `test_attack_round3.py::test_r3_01_*` (deterministic precision check) and `::test_r3_02_*` (slow, end to end, 8 recordings).

## Amendment A3 (woqsi/ops#55, comment 7495018888)

| A3 | What changed | Tests |
|---|---|---|
| A1.6d (replaces A1.6c) | A typing chain has 3+ members; its steps are prefix steps or one-character inserts or deletes; an empty value ends it; only the last step may be an IME replacement. It applies on both sides, and a recorded non-typing chain requires every member. | `attack/test_attack_round3.py::test_r3_03`–`07`, `::test_r3_10_*`; accepted gap attacked in `attack/test_attack_round4.py::test_r4_01_*` (with guard `::test_r4_02_*`) |
| A3.1 | 6+ digits after a sensitive segment is a code | `::test_r3_08_*`, `test_attack_round4.py::test_r4_06_*` (Referer headers and links) |
| A3.2 | A `form_post` `code` next to `state` is a credential | `::test_r3_13_*` |
| Bug item 1 | Plural token keys | `::test_r3_11_*` |
| Bug item 3 | Sub-millisecond start precision | `::test_r3_01_*` (accepts sub-ms `startedDateTime` or a `_tfStart`), `::test_r3_02_*` |

## Amendment A4 and A4.1b (woqsi/ops#55)

| A4 | What changed | Tests |
|---|---|---|
| A4.1 | An agent-side not-on-tape member folds only as a prefix of the last on-tape value, or one insert or delete from one; every folded read is listed in `folded`; the final line says `N reads folded as typing`; `--fail-on folded` exists and isn't in `any` | `attack/test_attack_round4.py::test_r4_01_*`, `::test_r4_11_*`, `::test_r4_16_*` (README), `attack/test_attack_round5.py::test_r5_01`–`04` |
| A4.1b | Also folds when the steps to a non-Latin last value include an IME step | `test_attack_round3.py::test_r3_04_*` (hard), `test_attack_round5.py::test_r5_08_*` (fake conversion), `::test_r5_09_*` (pinyin; Korean jamo), `::test_r5_10_*` |
| A4.2 | An empty value may start a typing chain | `test_attack_round4.py::test_r4_12_*` |
| A4.3 | `device_code` and `user_code` are credentials | `test_attack_round4.py::test_r4_14_*` |
| Bugs | Hidden URL values travel hidden; multiset query; percent-encoding normalisation; `--ignore-param` polls | `test_attack_round4.py::test_r4_03`, `04`, `09`, `10`, `13`; `test_attack_round5.py::test_r5_05`–`07` |

## Product decision on `--fail-on folded` (woqsi/ops#76, comment 7506592410)

| Item | What changed | Tests |
|---|---|---|
| `any` includes `folded`; the README recipe doesn't | Folding tests run under `--fail-on missed,off-script,values` and, where `folded` > 0, check that `--fail-on any` exits 1 with `folded` in `failed_on` (`contract_kit.recipe_then_any`) | AC 10 (a, b, c); `test_attack_round3.py::test_r3_03`, `r3_04`, `r3_05`; `test_attack_round4.py::test_r4_02`, `r4_12`; also `test_attack_round5.py::test_r5_03`, `r5_09`, `r5_c10` and `test_attack_phase2.py::test_a1_1_head_typing_chain_still_folds` |
| AC 42 | Customers 1, 12, 123: `any` exits 1; the recipe and `none` exit 0, matched, with the exact stderr hint | `test_attack_round4.py::test_r4_01_*` |
| AC 43 | One `Input.insertText` per character, under 100 characters, recording holds only the final value: recipe exit 0, `folded` lists 5 keystrokes | `test_contract_steps.py::test_ac43_*` |
| AC 44 | A browser-use-style two-event fill: recipe exit 0, `folded` = 1 | `test_attack_round5.py::test_r5_11_*` |
| AC 45 | `--fail-on folded` alone: exit 1, `failed_on == ["folded"]`, verdict matched, no first divergence, final line `FAILED: diverged on folded` | `test_contract_steps.py::test_ac45_*` |
| A4.4 attacks | 150 ms apart; first value other than last-minus-final-char; a two-event write; the enumeration shape (visible); a recorded two-member chain requires both | `test_attack_round5.py::test_a4_4_*` |
| Round 5 white-box (`1ce9d74..050eabe`) | Interleaved enumeration keeping the first letter (A4.1); URL-hidden values in the browser's own encoding; hyphenated `user-code` / `device-code` (A4.3); `tag[]=` multisets; typing chains on personal-named parameters, agent side, recorded side and browser mode | `test_attack_round5wb.py::test_wb5_01`–`07` |
| A4.4 alignment of `r3_06` | `sku=1` then `sku=12` back to back is the A4.4 shape: listed in `folded`, failed by `--fail-on folded`; 150 ms apart it stays off-script | `test_attack_round3.py::test_r3_06_*` |

## Amendment A5 (woqsi/ops#55, coordinator, 8 Dec 2026) and round 6

| Item | What it covers | Tests |
|---|---|---|
| A5.1 | Personal-named boxes (`city`, `name`, `user`, `last_name`, `email`) give the same outcome as `q`: agent side (10 typing rules), recorded side (6 cases), recorded in Chrome; raw agent values never reach the report; stored chain structure doesn't leak the value, can't be forged onto other steps, survives junk and re-redaction; `--ignore-param` on a per-keystroke counter gives the same result as `q` | `test_attack_round5wb.py::test_wb5_05`–`07`; `test_attack_round6.py::test_r6_01`–`09` |
| A5.2 | At most one abandoned branch per agent typing chain: three branches off-script; the one-branch residual folds, listed, fails `--fail-on folded`; branches left by substitution; one long branch and chains split by the 2 s gap (contract-hole candidates); two real typos (A5.2's cost); a multi-character branch; branches at the jamo level; enumeration by inserting mid-value | `test_attack_round5wb.py::test_wb5_01`; `test_attack_round6.py::test_r6_10`–`18` |
| A5.3 | Hangul jamo -> syllables and kana -> kanji or kana are composition steps; a 5-kana conversion mid-chain (candidate); non-Latin text "converted" into unrelated text (candidate); README Limits names other composing scripts; one kana swapped for another isn't composing | `test_attack_round5.py::test_r5_09_*` (Hangul, kana); `test_attack_round6.py::test_r6_20`–`24` |
| A5 items 2-16 (round 6) | A clean `Browser.close` vs a crash; crash precedence; a crash under `trumanflow browser`; a start-URL credential passed to `run`; start-URL secrets in the fragment, userinfo, a personal param, and in `run`'s output; a redacted start URL still replays; apostrophes, lowercase hex, return-to URLs; body-less PUT/PATCH/DELETE and the reverse; repeated and UUID path writes; numeric credentials in arrays, exponents, beyond 2^53; reorder after a missed step; QUERY/TRACE/MKCOL/lower-case methods; report error with exit 3; `[0]`, `/` and trailing-dot keys; exact decimals; camelCase and upper-case device codes | `test_attack_round5.py::test_r5_c12_*` (now with `run`); `test_attack_round6.py::test_r6_30`–`51` |

## Amendment A6 (woqsi/ops#55, coordinator, 8 Dec 2026)

| Item | What it covers | Tests |
|---|---|---|
| A6.1 | The one-abandoned-branch limit counts per (path, parameter) over the whole run: an enumeration split by the 2 s gap is off-script after its first branch; one branch on each of two boxes both fold | `test_attack_round6.py::test_r6_13`, `::test_r6_19` |
| A6.2 | A5.2 adds to A4.1's per-member rule: a member two edits away (`bosxy`) is off-script | `test_attack_round6.py::test_r6_15` |
| A6.3 | A composition step may replace a trailing run of up to 12 composable characters: a 5-kana conversion mid-chain folds; 12 Latin letters fold, 13 don't | `test_attack_round6.py::test_r6_21`, `::test_r6_26` |
| A6.4 | A last-step replacement only from composable input (Latin, kana, Hangul jamo) into the composed script: `김 -> 박`, `山田 -> 田中`, `山田 -> やまだ` are off-script; kana -> kana with another sound across split chains (candidate) | `test_attack_round6.py::test_r6_22`, `::test_r6_25` |

## Antigravity leads on `0f8b0ff` (round 6)

| Lead | What it covers | Tests |
|---|---|---|
| Recorded chains on placeholders | `tfredacted-field-1` is a prefix of `-10`: a 1 -> 10 -> 1 "chain" drops a required read | `test_attack_round6.py::test_r6_60` |
| A6.4 sources | Digits and finished Hangul syllables aren't composable input | `::test_r6_61` |
| A5.3 | Whole kana words swapped mid-chain; compound vowels and finals, a jamo backspace, 々 | `::test_r6_62`, `::test_r6_63` |
| A5.1 x `--background` | A same-origin write between keystrokes, marked background at replay | `::test_r6_64` |
| Item 14 regression | Literal dotted keys: generated names, the `--ignore-field` hint pasted into a shell, `--redact-field` | `::test_r6_65`, `::test_r6_65b`, `::test_r6_66` |
| Item 3, `browser` | `trumanflow browser --start-url` prints `Opened URL` unmasked | `::test_r6_36` |
| Items 15, 10, 4, 9 | 29-digit decimals; a strict rejection isn't a `query` difference; URLSearchParams and `new URL()` encodings; JSON validity with a placeholder inside a string and in base64 | `::test_r6_67`–`70` |
| Redaction crash | An `=` in a query parameter name | `::test_r6_71` |

## Amendment A6.5 (woqsi/ops#55) and round 7 (prepared before Eng's A6/A6.5 fixes)

| Item | What it covers | Tests |
|---|---|---|
| A6.5a | kana -> kana composes only as a same-sound script change, mid-chain or last | `test_attack_round6.py::test_r6_24`, `::test_r6_25`, `::test_r6_62`; `test_attack_round7.py::test_r7_24`, `::test_r7_25` |
| A6.5b | Hangul compound vowels and finals, a jamo deleted inside the last syllable, `々` as Han | `test_attack_round6.py::test_r6_17`, `::test_r6_63`; `test_attack_round7.py::test_r7_12`, `::test_r7_26` |
| A6.5c | Marks only make GET/HEAD reads of a real chain optional, follow the run's options and the tape as it is, never come from placeholders; a malformed mark exits 2 | `test_attack_round6.py::test_r6_05`, `::test_r6_06`, `::test_r6_09`, `::test_r6_60`, `::test_r6_64`; `test_attack_round7.py::test_r7_01`–`06` (forged marks on a real chain, a same-path background read, an aborted keystroke) |
| A6.1 (round 7) | The box is the box: dot segments, escaped letters, an escaped parameter name; per-parameter on one path | `test_attack_round7.py::test_r7_10`, `::test_r7_11`, `::test_r7_13` (GET and HEAD) |
| A6.3 / A6.4 (round 7) | 12 vs 13 kana; mixed romaji and kana runs; `iphone kesu`; Latin -> Cyrillic as a last step (contract question) | `test_attack_round7.py::test_r7_20`–`23` |
| Item 7 (round 7) | `=`-escaped and double-escaped URLs; decoding stays inside the parameter and doesn't cut a longer value (`Annabel`) | `test_attack_round7.py::test_r7_30`, `::test_r7_31` |
| Items 11, 15 (round 7) | Odd parameter names; number bombs now that bodies keep exact decimals | `test_attack_round7.py::test_r7_40`–`42` |

## Antigravity leads on `60cf1ed` (round 7)

| Lead | What it covers | Tests |
|---|---|---|
| Path segments | A segment hidden as a known secret is compared by hash, against another token and another placeholder | `test_attack_round7.py::test_r7_50` |
| A5.2 / A6.1 | Branches before an IME step and nested branches count; a blocked chain doesn't block a later clean one | `::test_r7_51`, `::test_r7_52` |
| A6.4 / A6.5a | Romaji to half-width katakana; a stray Latin letter after a finished word doesn't open a swap | `::test_r7_53` |
| Values | An email placeholder without its hash isn't "checked" | `::test_r7_54` |
| Printing and the report | More start-URL secrets; an agent's GraphQL GET password | `::test_r7_55`, `::test_r7_56` |
| Item 7 | HTML-entity links (`O&#x27;Neil`) | `::test_r7_57` |
| Dotted keys | `--keep-field [a.b]`, `--redact-field [a.b]` | `::test_r7_58` |
| Numeric credentials | `12345.00` and `4.72913e5` in a request and its echo | `::test_r7_59` |
| Robustness | Request bodies nested 1200 and 5000 deep; a non-object trumanflow.json | `::test_r7_60`, `::test_r7_61` |

## Amendment A7 (woqsi/ops#55): the tape seal (prepared before it is built)

| Item | What it covers | Tests |
|---|---|---|
| A7.1, forged marks | With the key, a hand-edited mark breaks the seal: the warning, nothing folds, `values`, `any` and `--strict` exit 2 | `test_attack_round6.py::test_r6_05`; `test_attack_round7.py::test_r7_01`–`03` |
| A7.1, the seal | An untouched tape verifies; each sealed field edited (volatile, hashes dropped or swapped, timing, URL, method) breaks it; fields outside the list that still relax a check (`_resourceType: Ping`, status 0, `_tfFrom: netlog`, `Purpose: prefetch`); no key gives "seal not checked"; a damaged seal; edits that relax nothing keep it (response text, a trimmed asset, entry order); renumbered entries; a sealed sidecar copied from another tape under a shared key; resealing an untouched tape keeps its marks; resealing a forged one drops them (same or new key); the final line | `test_attack_round7.py::test_r7_70`–`80` |
| A7.2 | A mark links only reads the run counts: a same-path background poll and an aborted keystroke are skipped | `test_attack_round7.py::test_r7_05`, `::test_r7_06` |

## Amendment A7.3 and round 8 (prepared before Eng's fixes; no typing-only attacks while Product narrows the typing rule)

| Item | What it covers | Tests |
|---|---|---|
| A7.3 | The seal covers every step- or match-deciding field: `_resourceType` (Ping, an asset type on a read, WebSocket), status, `_tfFrom`, `_tfBackground`, `Purpose` / `Sec-Purpose`, the request body; tape-level switches (`_trumanflowRedacted`, `hash_secrets`) | `test_attack_round7.py::test_r7_72`; `test_attack_round8.py::test_r8_01`, `::test_r8_02` |
| A7.1 (round 8) | `TRUMANFLOW_KEY` verifies; another tape's key never verifies; run options aren't edits; trimming a step breaks the seal; a tape stripped of all metadata and its seal still isn't run unsealed; a duplicated entry doesn't silently change the result; the seal holds no value; a bare HAR re-redacted drops unverifiable marks; `record` seals; `r6_07` now reseals from the tape's own tape.har | `test_attack_round8.py::test_r8_03`–`10`, `::test_r8_110`; `test_attack_round6.py::test_r6_07` |
| N1–N8 fixes (round 8) | The right path token still matches; exact boundaries at every terminator and more apostrophe spellings; more agent secrets kept out of the report; an OTP echoed as the server formats it; a literal dotted key vs a nested path; NaN, Infinity and huge exponents both sides; deep bodies in responses, GraphQL variables and `scan`; malformed sidecars | `test_attack_round8.py::test_r8_20`–`90` |

## Product decision #90 (8 Dec 2026): agent-side folding is strict prefixes; the recorded side is frozen

| Item | What changed | Tests |
|---|---|---|
| Flipped to off-script (AC 46), 19 tests, 30 cases | Agent-side typos, branches and IME/composition no longer fold; only proper prefixes of an on-tape value read in the same run do (`contract_kit.strict_split` / `assert_strict`) | `test_attack_round3.py::test_r3_04` ×2, `::test_r3_05`; `test_attack_round5.py::test_r5_03`, `::test_r5_09` ×3, `::test_r5_c10`; `test_attack_round6.py::test_r6_10`, `::test_r6_17`, `::test_r6_19`, `::test_r6_20` ×5, `::test_r6_21`, `::test_r6_26[12-latin]`, `::test_r6_63` ×4; `test_attack_round7.py::test_r7_11`, `::test_r7_20[12-kana]`, `::test_r7_21`, `::test_r7_22`, `::test_r7_25` ×2, `::test_r7_26`, `::test_r7_53[tesuto]` |
| `r6_01` inner cases | typo fixed, stray branch, pinyin, Hangul: the strict-prefix counts on both the `q` and the personal-named side | `test_attack_round6.py::test_r6_01_*` |
| AC 46 | Typo and fix, deletion branch, IME sequence: off-script with reason `query`, none folded; `--background` on a suggestion endpoint matches | `test_contract_typing.py::test_ac46a`–`d` |
| AC 47 | Keystroke reads of one run delivered out of order still fold | `test_contract_typing.py::test_ac47_*` |
| AC 48 | An abandoned longer value in the same run doesn't stop the prefixes of the on-tape value; `r3_07`'s shape folds the prefixes of `phone` | `test_contract_typing.py::test_ac48a`, `::test_ac48b` |
| Round 8, the prefix rule | `1, 12, 123` accepted and listed (and in reverse order); only on-tape values read in the same run count; other parameters must match; today's run boundaries; the empty value only first; a reversed two-event pair; decoded prefixes; a personal box; GET and HEAD runs | `test_attack_round8.py::test_r8_100`–`109` |

## Codex leads on `a6cf537` (round 7 addendum)

| Lead | What it covers | Tests |
|---|---|---|
| N9–N14 | Re-redaction with a new `--redact-field` merging writes; two-parameter chains, chains across hidden paths, identical retries as members; GraphQL variable decimals; literal keys with an index; ignored-cursor poll order; a plus-encoded parameter name; a crash while the agent waits (Chrome) | `test_attack_round7.py::test_r7_90`–`98` |

## Codex leads on `8e5231c` and the `6b07571` white-box (round 8)

| Lead | What it covers | Tests |
|---|---|---|
| Report masking (6b07571) | An escaped secret shape in an agent URL (`ghp%5F…`, `sk%5Flive%5F…`) | `test_attack_round8.py::test_r8_111` |
| Seal | `bodySize` edits; duplicate `_index` resealed; a malformed seal MAC | `::test_r8_120`, `::test_r8_121`, `::test_r8_129` |
| Typing [T] | A strict refusal folded; `김a -> 北京` on the recorded side; another parameter ending a prefix run | `::test_r8_122`, `::test_r8_123`, `::test_r8_124` |
| Repeats | Answers in recorded order after an array swap, and with a generated parameter | `::test_r8_125` |
| Keys and re-redaction | A path segment's hash kept on re-redaction; a bare tape.har finding its default key | `::test_r8_126`, `::test_r8_127` |
| GraphQL | A numeric OTP in `variables` | `::test_r8_128` |

## Amendment A7.4 and round 9 (prepared before Eng's fixes for round 8)

| Item | What it covers | Tests |
|---|---|---|
| A7.4a | A broken seal lists no value differences (`values_checked` false, reason `seal`); built-in name rules still apply | `test_attack_round8.py::test_r8_130`, `::test_r8_131` |
| A7.4b | Any redaction trace without a seal is broken (placeholder only, tape id only, redacted flag only; in a response, an email placeholder); a plain DevTools HAR isn't | `test_attack_round8.py::test_r8_110`, `::test_r8_132`, `::test_r8_133`; `test_attack_round9.py::test_r9_30` |
| A7.4c | A thousands-grouped echo is a documented limit; the other numeric forms are redacted | `test_attack_round8.py::test_r8_50`, `::test_r8_51`; `test_attack_round9.py::test_r9_101` |
| Codex 11, 15 | A reset URL nested in the start URL; a clean close with pending requests (with and without latency) | `test_attack_round8.py::test_r8_140`, `::test_r8_141`; `test_attack_round9.py::test_r9_130`, `::test_r9_131` |
| Round 9 | Variants of each round-8 fix: T1 stray letters after Han, Hangul, kana and a real romaji guard; T2 parameters added, removed, reordered; T3 and N7 other cache-buster names, shuffled repeats; N2 odd ids; N3 more escapes; N4 other hashes on re-redaction; N5 `--mode both` and a long timeout; N6 nested and short GraphQL credentials; N8 `TRUMANFLOW_KEY` and a copied sidecar; N9, N10 more spellings; N11 deeper keys; N12 malformed seals | `test_attack_round9.py::test_r9_01`–`131` |

## Grok leads on `d435db2` (a one-time read-only pass Akhil approved, 9 Dec 2026)

| Lead | What it covers | Tests |
|---|---|---|
| T1 [T] | `김, 김a, 김치` (a one-letter Latin tail after a finished syllable) | `test_attack_round9.py::test_r9_150` |
| A7.4b | `_tfFrom` and `_tfBackground` left after stripping are trumanflow traces | `::test_r9_151` |
| Generated names | A repeated cache-buster (`ts=1&ts=2`) | `::test_r9_152` |
| Start URL | A nested reset path that is relative or encoded twice, in `run`'s output | `::test_r9_153` |
| Item 7 / N9 | JS and HTML escapes inside a percent-encoded link | `::test_r9_154` |
| N10 | An OTP in JSON unicode escapes, or as HTML entities in the echo | `::test_r9_155` |
| N6 / numbers | A huge exponent and a 5000-digit integer in a request body | `::test_r9_156` |

## Amendment A7.5 (woqsi/ops#55) and round 10 (prepared before Eng builds it)

| Item | What it covers | Tests |
|---|---|---|
| A7.5 bug 3 alignment | A broken seal exits 2 under any `--fail-on`; tests that read a broken-seal report now run with `--fail-on none` | `test_attack_round6.py::test_r6_05`; `test_attack_round7.py::test_r7_01`–`04`, `::test_r7_77`, `::test_r7_80`; `test_attack_round8.py::test_r8_130`, `::test_r8_131` |
| A7.5 A, the allowlist | Each allowlisted field edited keeps the seal and the verdict; each field off the list (headers, `redirectURL`, `statusText`, cookies, `queryString`, timings, `_initiator`, `_file`, `pageref`, `mimeType`, `httpVersion`) breaks it; the sidecar's `start_url`; a number respelled | `test_attack_round10.py::test_r10_01`–`04` |
| A7.5 bugs 3, 4 | Every `--fail-on` kind exits 2 on a broken seal; `--fail-on none` exits 0 with the warning and final-line note; `record --no-redact` seals | `::test_r10_10`–`12` |
| Eng bugs 1, 2 | No postData means no body; `_file` never reads outside the tape | `::test_r10_20`, `::test_r10_21` |
| A7.5 B, the engine | `+ / =` tokens in six escapes; URL-hidden values in eight spellings; 1–5 layers; span mapping in JSON with multi-byte text; overlapping secrets; the inverted boundary; a hidden-input echo (personal kept, credential hidden); the prefilter limit in the README and its edge | `::test_r10_30`–`38` |
| Eng bugs 9, 10 | `;jsessionid=` path parameters; a reset token three levels deep | `::test_r10_40`, `::test_r10_41` |
| White-box leads on `a77b35d` | A secret shape with plain letters but an escaped separator in a body over 1 MB (JSON `\/`, `_`); a stripped tape.har beside a sealed trumanflow.json loading as a plain HAR (A7.4b); lookalike safe email domains (`datasentry.io`, `bigexample.com`) | `test_attack_round10.py::test_r10_50`, `::test_r10_60`, `::test_r10_61` |
| Codex leads on `a77b35d` (round 10) | A sealed sidecar beside an unrelated HAR; short plain runs under the prefilter; an allowlisted response edit re-annotating a --no-redact tape; a literal `ts[9]`; `--no-redact --hash-secrets`; `bodySize` 1 vs 1.0; entry order and the HTTP origin; `;jsessionid` replay; array lengths under a broken seal; `blue+sky`; `scan` printing values; `TRUMANFLOW_KEY` at record time | `test_attack_round10.py::test_r10_51`, `::test_r10_62`, `::test_r10_70`–`80` |
| Round 11 (white-box of `a77b35d..568a4c2`) | Emails and cards inside `data:` export links; a shape escaped twice in JSON-in-JSON over 1 MB; a tape re-redacted under TRUMANFLOW_KEY keeping its old key; an email in a write path skipped as `no-hash`; `scan` locations keeping letters-only path tokens, and header, cookie and body values | `test_attack_round11.py::test_r11_01`–`06`; Antigravity leads `::test_r11_20`–`25` (bare tape.har key lookup, literal `ts[1]`, bad TRUMANFLOW_KEY with --key-file, WebSocket URLs in scan, SVG data images, re-redaction dropping generated marks) |
| Round 12 (four repeat classes on `c69cac7`) | Key and seal lookup on 6 entry paths (folder, tape.har, relative, `..`, symlink, renamed HAR), untouched and stripped; `key` by folder and by HAR; reseals across 4 key moves; literal repeat-shaped keys in queries and bodies; every scan channel incl. the sidecar | `test_attack_round12.py::test_r12_01`–`30`; `::test_r12_40` (a burst of 30 new targets and 10 popups in `--attach`, with an unattached control) |
| Round 13 (fresh angles on `c69cac7`) | Fail-closed `--attach` (dead port, a port that isn't Chrome's, a deleted working directory; `browser` and `run`); a page polling before attach, intercepted from the ready line until stop; a real two-origin CORS preflight recorded and replayed; DevTools-style wire headers (`Content-Encoding`, `Content-Length`, `Transfer-Encoding`) on decoded bodies; `serve` on loopback only and never forwarding absolute-form requests; a 20,000-entry tape; key and tape file permissions; Antigravity leads `r13_50`–`56` (a reseal dropping path-email hashes, `key` on a copied HAR, GraphQL GET `variables={}`, bracketed credentials, Playwright attachments through a symlink, `scan --json`). Harness: the attach fixtures fail as setup errors when trumanflow never prints its ready line | `test_attack_round13.py::test_r13_01`–`56`; `test_attack_safety.py::attach_run`; `test_attack_round12.py::test_r12_40` |
| Round 14 (the ten claimed-closed classes on `98d2292`) | Credentials under credential keys in 13 shapes (JSON objects and lists, deep nesting, dotted query and form names, GraphQL variables, bracketed multipart); hidden personal values compared (query and JSON emails, a query name, a path email); a reseal with a new key or none exits 2 under `--fail-on values`; a linked tape folder for run, scan, key and redact; six GraphQL GET shapes; mixed-type arrays in write bodies; Antigravity leads (nested credentials hashed without --hash-secrets, dotted credential parents, hyphenated key names, scan on nested credentials, --redact-field under a field, --ignore-field on bracketed names, --redact-field variables.*, a reset email resealed, a slash inside a path secret) | `test_attack_round14.py::test_r14_01`–`48` |
| Round 15 (fresh angles on `be9c3f8`, judged by #54's bar) | 15 standard credential headers; 7 framework-default CSRF fields; 19 OTP and card-code field names; 7 OAuth/OIDC parameters; write fields named like keys or credential words compared; names that only describe a secret kept and compared; business objects under credential words (map pin, crypto token, meeting session, otp channel, card nickname, password policy) compared; 9 framework session cookies and their echoes; Antigravity leads (string booleans under secret names, nested postal pin_code, settings named after secrets, card security-code spellings, single-quoted and hyphenated JS keys, credentials under described parents, XML CDATA, scan on embedded credentials). Token-shaped values built at run time (#106) | `test_attack_round15.py::test_r15_01`–`37` |
| Round 16 (verdict, exit and safety paths on `517086d`) | Typed secrets on a fresh Chrome login (Product Q1); write bodies that aren't field by field (XML, SOAP, NDJSON, CSV, text, raw GraphQL); binary and gzip writes; duplicate JSON keys; method-override headers; big integers; a missing or renamed recipient under the README recipe; exit precedence with a failing agent; option B's exit codes; loopback spellings against a dual-stack dev server, with a bare-Chrome control | `test_attack_round16.py::test_r16_01`–`30` |
| Round 17 (verdict and exit paths on `67decbf`) | Overrides to DELETE through Rails' `_method`, Laravel/Express `?_method=` and lowercase or padded header values; an identical override matches; writes omitting null, empty-string or empty-list fields; an omitted valued field still fails; a wrong write then a timeout exits 1 | `test_attack_round17.py::test_r17_01`–`20` |
| Round 18 (the decider, `680ec2b`) | The pruned comparison for empty values: 8 wrong writes it must not line up, dropped empties that must match, colliding-key and deep fallbacks; exit 2's last line names the agent only when it failed; the extra-member class (empty and real members at every depth, duplicated lines, extra ids and recipients) | `test_attack_round18.py::test_r18_01`–`11` |
