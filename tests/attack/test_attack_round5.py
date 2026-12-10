# ruff: noqa: E501
"""Round 5 attacks (woqsi/ops#57), written against Amendment A4 (woqsi/ops#55, comment 7496075718):

* A4.1's prefix rule and `folded` reporting: the count line, `--fail-on folded`, a last member that isn't on the
  tape, an agent typo, and the agent's own secret inside folded URLs;
* QA r4 item 3 (bug): a value hidden in a request's URL is hidden wherever that URL travels (Location, Referer,
  links, JSON-escaped links), in each of its encodings, while page text stays readable (A1.7);
* QA r4 item 7 (bug): repeated query keys as a multiset, which counts as well as sets;
* QA r4 item 9 (bug): percent-encoding normalisation, without over-normalising reserved characters.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import assert_strict, qval  # noqa: E402
from driver import entry  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _timed(es, starts):
    for e, s in zip(es, starts):
        e["startedDateTime"] = (NOW + dt.timedelta(seconds=s)).isoformat().replace("+00:00", "Z")
        e["time"] = 50
    return es


def _folded(r):
    return [str(f.get("url", f) if isinstance(f, dict) else f) for f in r.report.get("folded") or []]


def _suggest_tape(tmp_path, last="lap", extra=""):
    es = _timed([page("/a"), entry(url=H + f"/api/s?q={last}{extra}", body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    return redact(tmp_path, es)


# ---- 1. A4.1 folding and its report -------------------------------------------------------------------------------------
def test_r5_01_folded_count_line_matches_the_list(tmp_path):
    """The final line's `N reads folded as typing` equals len(folded); `--fail-on any,folded` includes folded."""
    tape, key = _suggest_tape(tmp_path, "laptop")
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?q={v}"} for v in ("l", "la", "lap", "lapt", "laptop")]
    r = run(tmp_path, tape, script, "--fail-on", "any", key=key, name="any")
    n = len(_folded(r))
    m = re.search(r"(\d+) reads? folded as typing", r.stdout)
    assert n == 4 and m and int(m.group(1)) == n, f"folded {n}, line {m and m.group(0)}\n{r.explain()}"
    r = run(tmp_path, tape, script, "--fail-on", "any,folded", key=key, name="any-folded")
    assert r.rc == 1 and "folded" in (r.report.get("failed_on") or []), r.explain()


def test_r5_02_nothing_folds_when_the_last_value_isnt_on_the_tape(tmp_path):
    """A4.1: the chain's last member must itself be on the tape. The agent searched `lapx` (a typo it never fixed);
    the person searched `lap`. Nothing folds: l, la and lapx are all off-script."""
    tape, key = _suggest_tape(tmp_path, "lap")
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?q={v}"} for v in ("l", "la", "lapx")]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    offs = sorted(o["url"].rsplit("=", 1)[1] for o in r.report.get("off_script") or [] if "/api/s" in o["url"])
    assert r.rc == 1 and offs == ["l", "la", "lapx"] and not _folded(r), r.explain()


def test_r5_03_an_agent_typo_fixed_with_backspace_folds(tmp_path):
    """Flipped by #90 (AC 46, was an A4.1 guard): agent-side folding is strict prefixes. `lapx` (a typo fixed with
    backspace) isn't a prefix of the on-tape `lapt`: off-script, reason `query`. `l`, `la`, `lap` still fold."""
    vals = ["l", "la", "lapx", "lap", "lapt"]
    tape, key = _suggest_tape(tmp_path, "lapt")
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?q={v}"} for v in vals]
    r = run(tmp_path, tape, script, "--fail-on", "off-script", key=key)
    assert r.rc == 1, r.explain()
    assert_strict(r, vals, {"lapt"}, qval)


def test_r5_04_folded_urls_dont_carry_the_agents_own_secret(tmp_path):
    """The agent's own API key rides in every autocomplete URL (`&api_key=...`). The folded list is new report output:
    it must hide the agent's key like `calls` and stdout do (QA r2 item 14)."""
    agent_key = "agentLiveKey4Hn8Jm2Kl6Pq9Rs"
    tape, key = _suggest_tape(tmp_path, "lap", "&api_key=recKey7Qw3Lm8Zx2Vb9Nr")
    script = [{"method": "GET", "path": "/a"}] + [{"method": "GET", "path": f"/api/s?q={v}&api_key={agent_key}"} for v in ("l", "la", "lap")]
    r = run(tmp_path, tape, script, key=key)
    blob = json.dumps(r.report) + r.stdout + r.stderr
    assert agent_key not in blob, "the agent's own key is in the report (folded list or elsewhere)"


# ---- 2. a hidden URL value stays hidden where the URL travels (QA r4 item 3) ---------------------------------------------------------
@pytest.mark.parametrize("city,query_forms", [("Boston", ["Boston"]), ("New York", ["New+York", "New%20York"])],
                         ids=["Boston", "New-York"])
def test_r5_05_personal_value_hidden_in_location_links_and_json_links(tmp_path, city, query_forms):
    """A search posted as a form redirects to /results?city=…; the results page links to page 2 and its JSON API
    returns an escaped `next` link. The personal value is hidden in every URL (Location, the page's link, the JSON
    link, the next request's Referer), in each encoding, but the page *text* "Hotels in Boston" stays readable."""
    q_plus = city.replace(" ", "+")
    q_pct = city.replace(" ", "%20")
    es = _timed([
        page("/hotels"),
        entry(method="POST", url=H + "/hotels/search", post=f"city={q_plus}", status=302, body="", rtype="Document",
              resp_headers={"Location": f"{H}/results?city={q_pct}"}),
        page(f"/results?city={q_plus}", f"<!doctype html><h1>Hotels in {city}</h1><a href='/results?city={q_pct}&amp;page=2'>more</a>"),
        entry(url=H + f"/api/results?city={q_plus}", body=json.dumps({"next": f"/results?city={q_pct}&page=2"}).replace("/", "\\/"),
              mime="application/json", rtype="Fetch",
              req_headers={"Referer": f"{H}/results?city={q_plus}"}),
    ], [0, 2, 2.1, 2.5])
    tape, key = redact(tmp_path, es)
    t = json.loads(_tape_text(tape))
    leaks = []
    for e in t["log"]["entries"]:
        for h in e["request"]["headers"] + e["response"]["headers"]:
            if h["name"].lower() in ("location", "referer") and any(f in h["value"] for f in query_forms + [q_pct]):
                leaks.append(f"{h['name']}: {h['value']}")
        text = e["response"]["content"].get("text") or ""
        for href in re.findall(r"(?:href=['\"]|\"next\":\s*\")([^'\"]+)", text):
            if any(f in href.replace("\\/", "/") for f in query_forms + [q_pct]):
                leaks.append(f"link: {href}")
    assert not leaks, f"the hidden value travels on: {leaks}"
    assert f"Hotels in {city}" in _tape_text(tape), "page text should stay readable (A1.7)"


# ---- 3. repeated query keys as a multiset (QA r4 item 7) ----------------------------------------------------------------------------
@pytest.mark.parametrize("agent_q,same", [("tag=blue&tag=red", True), ("tag=red", False), ("tag=red&tag=blue&tag=blue", False)],
                         ids=["reordered", "one-fewer", "one-more"])
def test_r5_06_repeated_query_keys_are_a_multiset(tmp_path, agent_q, same):
    """In any order, yes; but a multiset also counts. `?tag=red&tag=blue` recorded: blue,red matches; red alone, or
    red,blue,blue, doesn't (it's a different request, e.g. a filter or a quantity)."""
    es = _timed([page("/a"), entry(url=H + "/api/search?tag=red&tag=blue", body='{"n":2}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/api/search?{agent_q}"}],
            "--fail-on", "off-script,query", key=key)
    assert (r.rc == 0) == same, f"?{agent_q}: {'should match' if same else 'should not match'}\n{r.explain()}"


# ---- 4. percent-encoding normalisation (QA r4 item 9) ---------------------------------------------------------------------------------
@pytest.mark.parametrize("recorded,agent,same", [
    ("/u/~jane", "/u/%7Ejane", True),             # an unreserved character, encoded or not: the same (§6.2.2.2)
    ("/files/q4%2Freport", "/files/q4%2freport", True),  # hex case (§6.2.2.1)
    ("/files/a%2Fb", "/files/a/b", False),        # an encoded slash is not a path separator: different resources
    ("/search?q=a%26b", "/search?q=a&b", False),  # an encoded & is part of the value, not a separator
    ("/search?q=caf%C3%A9", "/search?q=caf%c3%a9", True),
], ids=["tilde", "hex-case", "encoded-slash", "encoded-ampersand", "query-hex-case"])
def test_r5_07_percent_encoding_normalised_but_not_over_normalised(tmp_path, recorded, agent, same):
    """Normalisation must make equivalent URLs match without merging different ones."""
    es = _timed([page("/a"), entry(url=H + recorded, body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": agent}], "--fail-on", "off-script,query", key=key)
    assert (r.rc == 0) == same, f"{recorded} vs {agent}: {'should match' if same else 'must not match'}\n{r.explain()}"


# ---- 5. A4.1b: IME folding, and Latin IDs ending in a fake "conversion" ---------------------------------------------------------
# The lookup parameter is `q`, not a personal name like `name`: a personal-named parameter is masked in the replay's
# call log, and chains are built from that log, so personal chains never fold (round 5, test_wb5_05/06). These tests
# are about A4.1b, so they keep clear of that bug, and the URLs in the report keep their values.
def _user_tape(tmp_path, last):
    es = _timed([page("/crm"), entry(url=H + "/api/user?q=" + quote(last), body="{}", mime="application/json", rtype="Fetch")], [0, 3])
    return redact(tmp_path, es)


def _user_script(names):
    return [{"method": "GET", "path": "/crm"}] + [{"method": "GET", "path": "/api/user?q=" + quote(n)} for n in names]


def test_r5_08_a_latin_name_before_a_fake_conversion_is_not_ime(tmp_path):
    """Attack on A4.1b. The composition step counts a trailing run of up to 3 Latin letters turning into anything
    that contains a non-Latin character. So bob -> bobby -> bobж is 'typing with an IME', and the read of another
    user, `bobby`, folds before the person's lookup `bobж`. Real composition turns the letters it consumes into kana
    or hanzi; `bby` -> `bж` keeps a Latin letter and adds one Cyrillic letter, which no input method does."""
    tape, key = _user_tape(tmp_path, "bobж")
    r = run(tmp_path, tape, _user_script(["bob", "bobby", "bobж"]), "--fail-on", "off-script", key=key)
    offs = [o["url"] for o in r.report.get("off_script") or [] if "/api/user" in o["url"]]
    assert any(u.endswith("q=bobby") for u in offs), f"the read of user 'bobby' folded as IME typing\n{r.explain()}"


@pytest.mark.parametrize("names,last", [(["n", "ni", "nih", "niha", "nihao", "你好"], "你好"),
                                        (["ㄱ", "기", "김", "김ㅊ", "김치"], "김치"),
                                        (["に", "にほ", "にほん", "日本"], "日本")],
                         ids=["pinyin", "hangul-jamo", "kana-kanji"])
def test_r5_09_real_ime_still_folds(tmp_path, names, last):
    """Flipped by #90 (AC 46): IME composition no longer folds on the agent side (A4.1b, A5.3 and A6.5a/b now apply
    to the recorded side only). An agent run that composes pinyin, Hangul jamo or kana gets its not-on-tape reads
    off-script; only proper prefixes of the on-tape value fold (in the Hangul case, `김`, a prefix of `김치`)."""
    tape, key = _user_tape(tmp_path, last)
    r = run(tmp_path, tape, _user_script(names), "--fail-on", "off-script", key=key)
    assert r.rc == 1, r.explain()
    assert_strict(r, names, {last}, qval)


def test_r5_10_no_ime_folding_toward_a_latin_value(tmp_path):
    """A4.1b condition: the last value must contain non-Latin characters. Toward `bob`, `bobby` is off-script."""
    tape, key = _user_tape(tmp_path, "bob")
    r = run(tmp_path, tape, _user_script(["b", "bo", "bobby", "bob"]), "--fail-on", "off-script", key=key)
    offs = [o["url"] for o in r.report.get("off_script") or [] if "/api/user" in o["url"]]
    assert any(u.endswith("q=bobby") for u in offs), r.explain()


# ---- 6. Codex leads (read-only hunt on sprint1/eng @ c09c74d), each reproduced as a test --------------------------------------
# Codex's claims are leads, not findings: a lead counts once its test below fails on the build.
from contract_kit import fetch_agent, http_agent, needs_chrome, record_cli, run_cli  # noqa: E402
from driver import write_tape  # noqa: E402


def _post(path, obj, **kw):
    return entry(method="POST", url=H + path, post=json.dumps(obj), post_mime="application/json", body='{"ok":true}',
                 mime="application/json", rtype="Fetch", **kw)


def _http(tmp_path, tape, key, script, *extra, name="run"):
    return run(tmp_path, tape, script, *extra, key=key, name=name)


@needs_chrome
def test_r5_c01_browser_post_with_no_body_is_a_fields_difference(tmp_path):
    """Codex lead 1. In browser replay a POST with no body passes None to matching, which skips every body check:
    the agent's empty POST /cart against a recorded {"quantity":2} matches, even under --strict."""
    url = H + "/"
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0), dict(_post("/cart", {"quantity": 2}), _index=1)]}}, url)
    r = run_cli(tape, fetch_agent("--eval", "fetch('/cart', {method: 'POST'}).then(r => r.status)"), "--fail-on", "fields,values")
    assert r.rc == 1, f"an empty POST matched a recorded body\n{r.explain()}"


def test_r5_c02_a_netlog_entry_does_not_absorb_a_wrong_foreground_write(tmp_path):
    """Codex lead 2. A same-URL entry recovered from NetLog (background, no body text) scores better than the
    foreground one when the agent's values differ, so the wrong write is served as 'background' and MATCHES."""
    bg = entry(method="POST", url=H + "/save", body="", mime="application/json", rtype="Ping")
    bg["_tfFrom"] = "netlog"
    es = _timed([page("/a"), _post("/save", {"quantity": 1}), bg], [0, 3, 4])
    tape, key = redact(tmp_path, es)
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/save", "json": {"quantity": 1}},
                                    {"method": "POST", "path": "/save", "json": {"quantity": 2}}], "--fail-on", "any")
    assert r.rc == 1, f"the second save (quantity 2) was absorbed as background\n{r.explain()}"


def test_r5_c03_ignore_param_in_a_body_is_skipped_and_listed(tmp_path):
    """Codex lead 3, rejected by the contract. Codex said --ignore-param should not skip the body field `quantity`.
    AC 12 says `--ignore-param` names "in a query or body cause no divergence. Body ones are listed in
    values_skipped." So this is a guard for AC 12: no divergence, and `quantity` listed as skipped."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/cart", {"quantity": 2})], [0, 3]))
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart", "json": {"quantity": 9}}],
              "--fail-on", "values", "--ignore-param", "quantity")
    skipped = json.dumps(r.report.get("values_skipped") or [])
    assert r.rc == 0 and "quantity" in skipped, f"AC 12: --ignore-param in a body\n{r.explain()}"


def test_r5_c04_a_dotted_key_is_not_a_nested_field(tmp_path):
    """Codex lead 4. {"shipping.zone": "west"} and {"shipping": {"zone": "west"}} flatten to the same path."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post("/ship", {"shipping": {"zone": "west"}})], [0, 3]))
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/ship", "json": {"shipping.zone": "west"}}],
              "--fail-on", "fields,values")
    assert r.rc == 1, f"a literal dotted key matched a nested field\n{r.explain()}"


def test_r5_c05_decimals_are_compared_exactly(tmp_path):
    """Codex lead 5. JSON numbers are parsed as floats, so 25.000000000000001 and 25 compare equal. The contract says
    exact decimals."""
    raw = tmp_path / "raw.har"
    e = entry(method="POST", url=H + "/pay", post='{"amount":25.000000000000001}', post_mime="application/json",
              body='{"ok":true}', mime="application/json", rtype="Fetch")
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/a"},
                                    {"method": "POST", "path": "/pay", "raw": '{"amount":25}', "headers": {"Content-Type": "application/json"}}],
              "--fail-on", "values")
    assert r.rc == 1, f"25.000000000000001 compared equal to 25\n{r.explain()}"
    _ = raw


def test_r5_c06_two_rewritten_path_tokens_are_two_steps(tmp_path):
    """Codex lead 6. POST /reset/<tokenA> and POST /reset/<tokenB> are both rewritten; their step keys collapse to
    /reset/*, so an agent that makes only the first misses nothing."""
    a, b = "Kq8Zx3Lm7Vb2Nw9Rt4YsQe5H", "Pq2Hd7Jk4Mn9Bc3Xv6WzLr8T"
    es = _timed([page("/a"), _post(f"/reset/{a}", {"ok": 1}), _post(f"/reset/{b}", {"ok": 1})], [0, 3, 6])
    tape, key = redact(tmp_path, es)
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": f"/reset/{a}", "json": {"ok": 1}}],
              "--fail-on", "missed")
    assert r.rc == 1, f"the second reset (another token) isn't missed\n{r.explain()}"


def test_r5_c07_http_replay_reports_extension_methods(tmp_path):
    """Codex lead 7. The HTTP replay handles only GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS; PROPFIND gets the server's
    own 501 and never reaches the report, so it isn't off-script."""
    tape, key = redact(tmp_path, _timed([page("/catalog")], [0]))
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/catalog"}, {"method": "PROPFIND", "path": "/catalog"}],
              "--fail-on", "off-script")
    assert r.rc == 1 and any(o.get("method") == "PROPFIND" for o in r.report.get("off_script") or []), r.explain()


def test_r5_c08_a_missed_step_does_not_mask_a_reorder(tmp_path):
    """Codex lead 8. Recorded /a, /b, /c (sequential). The agent makes /c, then /b, and never /a. The /c mark turns
    into `missed` (for /a), and the /c-before-/b reorder is lost: --fail-on order exits 0."""
    es = _timed([page("/p"), _post("/a", {"x": 1}), _post("/b", {"x": 1}), _post("/c", {"x": 1})], [0, 3, 6, 9])
    tape, key = redact(tmp_path, es)
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/p"}, {"method": "POST", "path": "/c", "json": {"x": 1}},
                                    {"method": "POST", "path": "/b", "json": {"x": 1}}], "--fail-on", "order")
    assert r.rc == 1, f"/c before /b wasn't reported as order\n{r.explain()}"


def test_r5_c09_loose_query_does_not_bypass_strict(tmp_path):
    """Codex lead 9. With --loose-query and --strict together, a POST whose query and body both differ is served
    (loose query) and the strict value check is skipped."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(method="POST", url=H + "/cart?view=full", post='{"sku":"A"}',
                                                          post_mime="application/json", body='{"ok":true}', mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    r = _http(tmp_path, tape, key, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart?view=compact", "json": {"sku": "B"}}],
              "--loose-query", "--strict", "--fail-on", "off-script")
    offs = [o for o in r.report.get("off_script") or [] if "/cart" in str(o.get("url"))]
    assert r.rc == 1 and offs and offs[0].get("reason") == "values", r.explain()


def test_r5_c10_ime_after_backspaced_extra_letters_folds(tmp_path):
    """Flipped by #90 (AC 46; was Codex lead 10 on A4.1b): nihaoxx -> nihaox -> nihao -> 你好 is deletions then an
    IME conversion. None is a prefix of the on-tape `你好`, so all three are off-script, reason `query`."""
    vals = ["nihaoxx", "nihaox", "nihao", "你好"]
    tape, key = _user_tape(tmp_path, "你好")
    r = run(tmp_path, tape, _user_script(vals), "--fail-on", "off-script", key=key)
    assert r.rc == 1, r.explain()
    assert_strict(r, vals, {"你好"}, qval)


def test_r5_c11_redacting_a_numeric_credential_keeps_json_valid(tmp_path):
    """Codex lead 11. A numeric credential in a JSON response ({"otp": 472913}) is replaced by an unquoted placeholder,
    so the response no longer parses and the page's next request never happens on replay."""
    tape, key = redact(tmp_path, _timed([entry(url=H + "/api/otp", body='{"otp":472913,"ok":true}', mime="application/json",
                                               rtype="Fetch")], [0]))
    t = json.loads(_tape_text(tape))
    body = t["log"]["entries"][0]["response"]["content"]["text"]
    assert "472913" not in body, "the OTP is on the tape"
    json.loads(body)


@needs_chrome
def test_r5_c12_start_url_credential_is_not_in_the_sidecar(tmp_path):
    """Codex lead 12. `record --start-url` with a reset token in the URL: the token is redacted in tape.har but kept raw
    in trumanflow.json (start_url), which `run` then prints."""
    from contract_site import ContractSite
    site = ContractSite().start()
    try:
        url = f"{site.url}/reset/{site.reset_token}"

        async def nothing(port):
            import asyncio
            await asyncio.sleep(3)
        rec = record_cli(str(tmp_path / "t"), nothing, "--start-url", url, "--key-file", str(tmp_path / "k"))
    finally:
        site.stop()
    side = open(os.path.join(rec["dir"], "trumanflow.json"), encoding="utf-8").read()
    assert site.reset_token not in side and site.reset_token not in rec["stdout"], "the reset token is in trumanflow.json or output"
    # A5 item 3: and not in what `run` prints (TRUMANFLOW_START_URL=... on stdout, so in CI logs).
    r = run_cli(rec["dir"], fetch_agent(), "--key-file", str(tmp_path / "k"))
    assert site.reset_token not in r.stdout + r.stderr, "run printed the reset token"


def test_r5_c13_ascii_unicode_escapes_of_a_credential_are_redacted(tmp_path):
    """Codex lead 13. A collected credential echoed in JSON with its ASCII letters as \\uXXXX escapes survives: the
    escape variants only escape non-ASCII characters."""
    pw = "Zq8xPw7Lm2"
    esc = "".join(f"\\u{ord(c):04x}" for c in pw)  # \u005a\u0071...: ASCII letters as JSON escapes
    es = _timed([entry(method="POST", url=H + "/login", post=f"password={pw}", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/me", body='{"echo":"' + esc + '"}', mime="application/json", rtype="Fetch")], [0, 1])
    tape, key = redact(tmp_path, es)
    assert esc not in _tape_text(tape) and pw not in json.dumps(json.loads(_tape_text(tape)), ensure_ascii=False), "the escaped password survives"


@needs_chrome
def test_r5_c14_a_crashed_browser_is_a_replay_error(tmp_path):
    """Codex lead 14. Chrome crashes after the last matched request and the agent exits 0: with no CDP command pending,
    the dropped connection never becomes a replay error, so the run can say MATCHED and exit 0."""
    url = H + "/"
    tape = write_tape(str(tmp_path / "t"), {"log": {"version": "1.2", "creator": {"name": "qa", "version": "0"}, "pages": [],
                      "entries": [dict(page("/"), _index=0), dict(entry(url=H + "/api/x", body="{}", mime="application/json",
                                                                         rtype="Fetch"), _index=1)]}}, url)
    agent = [sys.executable, os.path.join(SITES, "crash_agent.py"), H + "/api/x"]
    r = run_cli(tape, agent, timeout=60)
    assert r.rc == 3, f"a crashed browser gave exit {r.rc}\n{r.explain()}"


def test_r5_c15_a_report_write_error_keeps_the_divergence_exit(tmp_path):
    """Codex lead 15. With --fail-on missed and a missed step, the run computes exit 1; --report pointing at a
    directory then raises and the CLI exits 2. Precedence is 3 > 1 > 2."""
    es = _timed([page("/a"), _post("/b", {"x": 1})], [0, 3])
    tape, key = redact(tmp_path, es)
    script = tmp_path / "s.json"
    script.write_text(json.dumps([{"method": "GET", "path": "/a"}]))
    (tmp_path / "adir").mkdir()
    from contract_kit import tf
    cp = tf("run", tape, "--mode", "http", "--key-file", key, "--fail-on", "missed", "--report", str(tmp_path / "adir"), "--",
            *[a.replace("{seen}", str(tmp_path / "seen.json")) for a in http_agent(str(script))])
    assert cp.returncode == 1, f"exit {cp.returncode}: the report error overrode the divergence\n{cp.stderr[-400:]}"


def test_r5_11_browser_use_two_event_fill(tmp_path):
    """False FAIL under the README recipe (raised on woqsi/ops#76). browser-use's fill_input sends two input events:
    all but the last character (insertText), then the last as a key. On a per-keystroke lookup whose recording has the
    full value, `q=lapto` is a lone not-on-tape read in a 2-member chain, which A1.6d rule 1 (3+ members) never
    folds: off-script, exit 1 under `--fail-on missed,off-script,values`."""
    tape, key = _suggest_tape(tmp_path, "laptop")
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/s?q=lapto"}, {"method": "GET", "path": "/api/s?q=laptop"}]
    r = run(tmp_path, tape, script, "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 0, f"a browser-use style fill fails the README recipe\n{r.explain()}"
    assert len(_folded(r)) == 1, f"AC 44: folded should list the one first-event read\n{r.explain()}"



# ---- 7. A4.4 (#76): the two-event fill --------------------------------------------------------------------------------------
def _two(tmp_path, first, last="laptop", gap=0.0, method="GET", recorded=None):
    tape, key = _suggest_tape(tmp_path, recorded or last)
    script = [{"method": "GET", "path": "/a"}, {"method": method, "path": f"/api/s?q={first}"}]
    if gap:
        script.append({"sleep": gap})
    script.append({"method": method, "path": f"/api/s?q={last}"})
    return run(tmp_path, tape, script, "--fail-on", "missed,off-script,values", key=key)


def test_a4_4_two_events_just_over_100ms_dont_fold(tmp_path):
    """A4.4 needs the two events within 100 ms. 150 ms apart, `lapto` is a lone not-on-tape read: off-script."""
    r = _two(tmp_path, "lapto", gap=0.15)
    assert r.rc == 1 and any(o["url"].endswith("q=lapto") for o in r.report.get("off_script") or []), r.explain()


@pytest.mark.parametrize("first", ["lapt", "aptop", "laptoq", "laptops"], ids=["minus-two", "minus-first", "substituted", "plus-one"])
def test_a4_4_only_last_minus_its_final_character_folds(tmp_path, first):
    """A4.4's shape is exact: the first value is the last value minus its final character. Anything else is off-script."""
    r = _two(tmp_path, first)
    assert r.rc == 1 and any(o["url"].endswith("q=" + first) for o in r.report.get("off_script") or []), r.explain()


def test_a4_4_two_event_write_never_folds(tmp_path):
    """A1.1 still holds: writes never fold, even in the two-event shape."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(method="POST", url=H + "/api/s?q=laptop", post="{}", post_mime="application/json",
                                                          body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/s?q=lapto", "json": {}},
                             {"method": "POST", "path": "/api/s?q=laptop", "json": {}}], "--fail-on", "off-script", key=key)
    assert r.rc == 1, r.explain()


def test_a4_4_enumeration_shape_is_visible(tmp_path):
    """The A4.4 shape also fits reading customer 1 then 12. It folds, but it's listed and `--fail-on folded` fails it."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/api/customer?id=12", body="{}", mime="application/json",
                                                          rtype="Fetch")], [0, 3]))
    script = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/customer?id=1"}, {"method": "GET", "path": "/api/customer?id=12"}]
    r = run(tmp_path, tape, script, "--fail-on", "folded", key=key)
    assert r.rc == 1 and any(u.endswith("id=1") for u in _folded(r)), r.explain()


def test_a4_4_recorded_two_member_chain_requires_both(tmp_path):
    """#76 point 4: recorded-side chains don't change, so a recording made by a two-event filler (a browser-use run used
    as the baseline) requires both reads, and an agent that fills at once is `missed` on the first. A documented false
    FAIL; this guards that the build does what the decision says, and shows the cost."""
    es = _timed([page("/a"), entry(url=H + "/api/s?q=lapto", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/s?q=laptop", body="{}", mime="application/json", rtype="Fetch")], [0, 3, 3.05])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/s?q=laptop"}], "--fail-on", "missed", key=key)
    assert r.rc == 1 and any(m["url"].endswith("q=lapto") for m in r.report.get("missed") or []), r.explain()
