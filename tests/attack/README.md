# Attack suite (QA, sprint 1)

These tests check what the 0.1.0 contract and the README promise. They are QA's, from woqsi/ops#57. Every failing test is a promise
that doesn't hold yet.

```bash
pytest tests/attack -q -rfX            # default set, about 2 minutes, needs Chrome
TF_SLOW=1 pytest tests/attack -q -rfX  # also the slow ones: --attach mode and extra agent variants
```

How it runs:
- **Headless and offline.** Every site is a local demo server in `tests/sites/`, and every secret is made up.
- **Some tests need no Chrome.** The hand-made HAR tests in `test_attack_offline.py` run without it.
- **They assert the 0.1.0 contract** (woqsi/ops#55), or the README where the contract is silent. The contract's own acceptance criteria are in `tests/test_contract_*.py` (see `tests/CONTRACT_TESTS.md`). The only xfails left are:
  - secrets the README admits it misses (M1–M7, frozen in `tests/sites/labels.py`);
  - a wrong `Range`, which is out of 0.1.0;
  - a digits-only phone number.

| File | Attacks |
|---|---|
| `test_attack_redaction.py` | 59 planted secrets, recorded raw and redacted. Request-side credentials and every `covered` or `UNLISTED` label are hard failures; M1–M7 survivors are xfail. |
| `test_attack_completeness.py` | COMPLETE while a beacon is missing or bodies are empty; beacons recovered onto the tape; the shared-worker script; no false GAPS. |
| `test_attack_replay.py` | Fidelity guards; the $99,999 wrong transfer, with and without `--strict`; reorder; ranges; redaction in page text and URLs; false FAILs (an identical agent, a quicker agent that fills inputs). |
| `test_attack_safety.py` | Escapes in `run` and `--attach` modes: new targets and contexts, speculation rules, `/sw.js`, WebRTC, preconnect. Also: responses Chrome rejects hang the page; 60 parallel requests; a cross-site iframe. |
| `test_attack_offline.py` | Crashes exiting 1 (the same code as "left the path"); redaction edge cases; HTTP-replay rewriting and proxying; matching; international phone formats. |
