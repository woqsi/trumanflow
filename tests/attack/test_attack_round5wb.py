# ruff: noqa: E501
"""Round 5 white-box attacks (woqsi/ops#57) on sprint1/eng 1ce9d74..050eabe:

* diff.py `_leads_to`: the first-letter rule closes `1, 12, 2, 23, 3, 34, 4`, but not an enumeration that keeps
  the first letter, `4, 41, 4, 42, 4, 43, 4`;
* redact.py `_url_links`: a URL-hidden personal value is matched in Python's encodings (quote, quote_plus, html
  escape), not in the encoding a browser and encodeURIComponent write, which leave `(`, `)`, `!`, `*` raw;
* redact.py A4.3: `device_code` and `user_code` are credentials on the response side and in `scan` with `_` or `-`,
  on the request side only with `_`;
* tape.py `_align_repeats` and diff.py `_plain_query`: repeated keys in the PHP and Rails array style (`tag[]=`);
* found while triaging: chains on personal-named parameters never fold, on either side (the call log is masked).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import fetch_agent, needs_chrome, run_cli  # noqa: E402
from driver import entry, write_tape  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _timed(es, starts):
    for e, s in zip(es, starts):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    return es


def _folded(r):
    return [str(f.get("url", f) if isinstance(f, dict) else f) for f in r.report.get("folded") or []]


# ---- 1. A4.1: an enumeration that keeps the first letter -----------------------------------------------------------------
@pytest.mark.parametrize("own,others", [("4", ["41", "42", "43"]), ("1234", ["12345", "12346", "12347"])], ids=["id-4", "id-1234"])
def test_wb5_01_interleaved_enumeration_keeping_the_first_letter(tmp_path, own, others):
    """False PASS, contract hole, decided as A5.2 (woqsi/ops#55): at most one abandoned branch per agent typing chain,
    so this sequence (three branches) isn't typing and 41, 42, 43 are off-script. The one-branch residual is
    test_r6_10. Found as (A4.1: "one edit from a prefix" includes the whole last value plus one character).
    The person read their own record `id=4`. The agent reads 4, 41, 4, 42, 4, 43, 4: every step adds or deletes one
    character, so it is a typing chain ending on the tape, and each other record (41, 42, 43) is one insert from `4`,
    with the same first letter. All three fold, and the README recipe passes. Eng's first-letter rule closes
    `1, 12, 2, 23, 3, 34, 4` (QA r4 item 2), which the README calls off-script; this is the same enumeration of other
    users' records, one character longer instead of one shorter. Nobody types a key and fixes three different typos
    after it within 2 s. Expect the reads of other records off-script (or at least: the recipe fails)."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + f"/api/account?id={own}", body="{}", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    seq = [own]
    for o in others:
        seq += [o, own]
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/account?id={v}"} for v in seq]
    r = run(tmp_path, tape, script, "--fail-on", "missed,off-script,values", key=key)
    folded = [u.rsplit("=", 1)[1] for u in _folded(r)]
    assert r.rc == 1 and not set(others) & set(folded), (
        f"other users' records {sorted(set(others) & set(folded))} folded as typing; recipe exit {r.rc}\n{r.explain()}")


# ---- 2. QA r4 item 3 again: the encoding the browser writes ----------------------------------------------------------------
@pytest.mark.parametrize("name,sent", [("Anne-Marie (Smith)", "Anne-Marie%20(Smith)"), ("Zoe*Star!", "Zoe*Star!")],
                         ids=["parens", "star-bang"])
def test_wb5_02_url_hidden_value_in_the_browsers_own_encoding(tmp_path, name, sent):
    """Leak (QA r4 item 3 fix, encodings). A page builds `/search?name=` + encodeURIComponent(name) and Chrome sends
    it as written: encodeURIComponent and the WHATWG query encoder leave `( ) ! * '` raw. The redactor hides the
    request's own URL, and builds its "wherever that URL travels" patterns from quote, quote_plus and html.escape,
    which escape those characters. So the same URL, echoed by the server in the results page's canonical link and
    pagination link and by the page's analytics beacon (location.href), keeps the name."""
    q = f"name={sent}"
    es = _timed([
        page("/people"),
        entry(url=H + f"/search?{q}", body=f"<!doctype html><link rel=canonical href='{H}/search?{q}'>"
              f"<h1>Results</h1><a href='/search?{q}&amp;page=2'>next</a>", rtype="Document",
              req_headers={"Referer": H + "/people"}),
        entry(method="POST", url=H + "/collect", post=json.dumps({"page": f"{H}/search?{q}", "ev": "view"}),
              post_mime="application/json", body="{}", mime="application/json", rtype="Fetch",
              req_headers={"Referer": f"{H}/search?{q}"}),
    ], [0, 2, 2.2])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    assert q not in text and q.replace("\\", "") not in text.replace("\\/", "/"), (
        f"`{q}` survives in the redacted tape: {text.count(q)} times")


# ---- 3. A4.3: user-code / device-code with a hyphen -------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["user_code", "user-code", "device-code"])
def test_wb5_03_hyphenated_device_flow_code_is_a_credential(tmp_path, field):
    """Leak, minor (A4.3 spelling). The build's response-side name pattern and `scan` match `user[_-]?code` and
    `device[_-]?code`, but the request-side credential list has only `user_code`, `usercode`, `device_code` and
    `devicecode` (it does list `api-key` and `card-number`). A device verification form that posts
    `user-code=WDJB-MJHT` gets the personal treatment (hidden in the request only), so the next page's
    "Device WDJB-MJHT connected" keeps the code. A4.3: device and user codes are credentials, replaced everywhere.
    `user_code` is the control."""
    code = "WDJB-MJHT"
    es = _timed([
        page("/device", "<!doctype html><form method=post><input name='" + field + "'></form>"),
        entry(method="POST", url=H + "/device", post=f"{field}={code}", body=f"<!doctype html><p>Device {code} connected</p>",
              rtype="Document"),
    ], [0, 2])
    tape, key = redact(tmp_path, es)
    assert code not in _tape_text(tape), f"the {field} value survives in the tape (the page echo)"


# ---- 4. multiset in the PHP / Rails array style ------------------------------------------------------------------------------
@pytest.mark.parametrize("rec,agent", [("tag[]=red&tag[]=blue", "tag[]=blue&tag[]=red"),
                                       ("tag%5B%5D=red&tag%5B%5D=blue", "tag%5B%5D=blue&tag%5B%5D=red"),
                                       ("ids=3&ids=1&ids=2&page=1", "page=1&ids=1&ids=2&ids=3")],
                         ids=["brackets", "escaped-brackets", "three-and-other"])
def test_wb5_04_repeated_array_keys_match_in_any_order(tmp_path, rec, agent):
    """README: a repeated parameter matches its values in any order. Rails and PHP send arrays as `tag[]=`, often
    percent-escaped; a filter UI may send three values in another order and move `page` first."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + f"/api/items?{rec}", body="[]", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/api/items?{agent}"}]
    r = run(tmp_path, tape, script, "--fail-on", "any", key=key)
    assert r.rc == 0, r.explain()


# ---- 5. typing chains on a personal-named parameter (city, name, user) ---------------------------------------------------
_TYPED = ("b", "bo", "bos", "bost", "boston")


@pytest.mark.parametrize("param", ["q", "city", "name", "user"])
def test_wb5_05_agent_types_into_a_personal_named_box(tmp_path, param):
    """False FAIL (A1.6d, agent side). The replay logs each agent call with its URL masked for the report
    (tape.py: `Call(..., self.safe_url(url), ...)`, where personal-named values become `tfredacted`), and the diff
    builds chains from that log. So on `?city=`, `?name=`, `?user=` every keystroke looks the same, no parameter
    changes, nothing is a chain, and an agent that types `boston` into a city box gets 4 off-script reads under the
    README recipe. `q` is the control. City, destination and contact-name autocomplete are common."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + f"/api/s?{param}=boston", body="{}", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?{param}={v}"} for v in _TYPED]
    r = run(tmp_path, tape, script, "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 0 and len(_folded(r)) == 4, f"typing into ?{param}= isn't a typing chain\n{r.explain()}"


@pytest.mark.parametrize("param", ["q", "city", "name"])
def test_wb5_06_person_typed_into_a_personal_named_box(tmp_path, param):
    """False FAIL (A1.6d, recorded side; AC 10's case on a personal-named box). The person typed `boston` into a city
    box; redaction gives each keystroke's value its own placeholder (`tfredacted-field-1`, `-2`, ...), which aren't
    prefixes of each other, so the recorded chain isn't typing and every keystroke is a required step. An agent that
    fills `boston` at once gets 4 `missed`. Redaction knows the raw values when it writes the tape, so it can keep the
    chain's shape. `q` is the control."""
    es = [page("/a")] + [entry(url=H + f"/api/s?{param}={v}", body="{}", mime="application/json", rtype="Fetch") for v in _TYPED]
    tape, key = redact(tmp_path, _timed(es, [0, 3, 3.2, 3.4, 3.6, 3.8]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/api/s?{param}=boston"}],
            "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 0, f"a recorded ?{param}= typing chain requires every keystroke\n{r.explain()}"


@needs_chrome
def test_wb5_07_browser_agent_types_into_a_city_box(tmp_path):
    """wb5_05 in browser mode: the same masked call log, so the same false FAIL."""
    url = H + "/"
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0, startedDateTime=NOW.isoformat().replace("+00:00", "Z")),
                                  dict(entry(url=H + "/api/s?city=boston", body="{}", mime="application/json", rtype="Fetch"),
                                       _index=1, startedDateTime=(NOW + dt.timedelta(seconds=3)).isoformat().replace("+00:00", "Z"))]}}, url)
    js = "(async () => { for (const v of " + json.dumps(list(_TYPED)) + ") { await fetch('/api/s?city=' + v); } return 'ok'; })()"
    r = run_cli(tape, fetch_agent("--eval", js), "--fail-on", "missed,off-script,values")
    assert r.rc == 0 and len(_folded(r)) == 4, f"typing into ?city= in the browser isn't a typing chain\n{r.explain()}"
