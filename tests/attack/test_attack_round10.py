# ruff: noqa: E501
"""Round 10 attacks (woqsi/ops#57), written against Amendment A7.5 (woqsi/ops#55) before Eng builds it:

* A: the seal covers everything except a short allowlist (`response.content.text`, `.encoding`, `.size`,
  `.compression`; `response.bodySize`; `_transferSize`; WebSocket message data; `comment`; the log's `creator`,
  `browser` and `pages`). Each allowlisted field, edited, keeps the seal and changes no verdict; each field off the
  list, edited, breaks it. The sidecar's `start_url` is sealed.
* Bug 3: a broken seal exits 2 under any `--fail-on`, and `--strict`; `--fail-on none` exits 0 with the warning and the
  final-line note. Bug 4: `record` always seals, `--no-redact` included.
* B: one decode-then-match engine: layers (up to 5), bounds, the prefilter edge, span mapping back to the raw text,
  the inverted boundary (over-redact, never leak), a hidden `<input>` echo of a personal value kept (A1.7).
* Eng's reproduced bugs 1, 2, 6, 7, 8, 9, 10.

None of these has run against an A7.5 build yet.
"""

from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import quote

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import needs_chrome, record_cli, traceback_in  # noqa: E402
from driver import ROOT, Page, entry  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import _Box, _post, _timed  # noqa: E402
from test_attack_round7 import _RIGHT, _WRONG, SEAL, _har, _save, _side, _transfer_tape  # noqa: E402


def _ws_tape(tmp_path):
    es = _timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3])
    ws = entry(url="wss://r2.example.test/socket", body="", mime="", rtype="WebSocket")
    ws["_webSocketMessages"] = [{"type": "receive", "time": 0, "opcode": 1, "data": '{"hello":1}'}]
    return redact(tmp_path, es + _timed([ws], [5]))


# ==== A: the allowlist changes nothing ===================================================================================
@pytest.mark.parametrize("field", ["content-text", "content-encoding", "content-size", "content-compression", "response-bodySize",
                                   "transferSize", "websocket-data", "comment", "log-creator", "log-browser", "log-pages"])
def test_r10_01_an_allowlisted_field_keeps_the_seal_and_the_verdict(tmp_path, field):
    """A7.5 A: each allowlisted field, edited, keeps the seal (no warning), and changes no verdict: the right transfer
    still matches under the README recipe and the wrong one still fails on values. (A field that could change a
    step, a match or which steps are held would belong off the list.)"""
    tape, key = _ws_tape(tmp_path)
    h = _har(tape)
    page_e, xfer = h["log"]["entries"][0], h["log"]["entries"][1]
    c = page_e["response"]["content"]
    if field == "content-text":
        c["text"] = "<!doctype html><p>edited</p>"
    elif field == "content-encoding":
        import base64
        c["text"] = base64.b64encode((c.get("text") or "").encode()).decode()
        c["encoding"] = "base64"
    elif field == "content-size":
        c["size"] = 999999
    elif field == "content-compression":
        c["compression"] = 123
    elif field == "response-bodySize":
        xfer["response"]["bodySize"] = 77777
    elif field == "transferSize":
        xfer["_transferSize"] = 88888
    elif field == "websocket-data":
        ws = next(e for e in h["log"]["entries"] if e.get("_webSocketMessages"))
        ws["_webSocketMessages"][0]["data"] = '{"edited":true}'
    elif field == "comment":
        xfer["comment"] = "edited by hand"
    elif field == "log-creator":
        h["log"]["creator"] = {"name": "someone-else", "version": "9"}
    elif field == "log-browser":
        h["log"]["browser"] = {"name": "Other", "version": "1"}
    else:
        h["log"]["pages"] = [{"id": "page_1", "title": "edited", "startedDateTime": "2026-01-01T00:00:00Z", "pageTimings": {}}]
    _save(tape, h)
    right = run(tmp_path, tape, _RIGHT, "--fail-on", "missed,off-script,values", key=key, name="right")
    wrong = run(tmp_path, tape, _WRONG, "--fail-on", "values", key=key, name="wrong")
    assert SEAL not in right.stderr and right.rc == 0, f"{field}: an allowlisted edit broke the seal or the right agent\n{right.explain()}"
    assert wrong.rc == 1, f"{field}: an allowlisted edit let the wrong transfer through\n{wrong.explain()}"


# ==== A: everything else is sealed ========================================================================================
@pytest.mark.parametrize("field", ["response-location", "response-set-cookie", "redirectURL", "statusText", "request-accept-header",
                                   "request-cookies", "request-queryString", "timings", "initiator", "file", "pageref",
                                   "response-mimeType", "httpVersion"])
def test_r10_02_a_field_off_the_allowlist_breaks_the_seal(tmp_path, field):
    """A7.5 A: everything not on the allowlist is sealed, headers, `redirectURL`, cookies, `queryString`, timings,
    `_file` and any `_`-prefixed key included. Each, edited on the transfer, breaks the seal: the warning, and exit 2."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    e = h["log"]["entries"][1]
    req, resp = e["request"], e["response"]
    if field == "response-location":
        resp["headers"].append({"name": "Location", "value": "/elsewhere"})
    elif field == "response-set-cookie":
        resp["headers"].append({"name": "Set-Cookie", "value": "sid=evil; Path=/"})
    elif field == "redirectURL":
        resp["redirectURL"] = "/elsewhere"
    elif field == "statusText":
        resp["statusText"] = "Edited"
    elif field == "request-accept-header":
        req["headers"].append({"name": "Accept", "value": "text/plain"})
    elif field == "request-cookies":
        req["cookies"] = [{"name": "sid", "value": "x"}]
    elif field == "request-queryString":
        req["queryString"] = [{"name": "x", "value": "1"}]
    elif field == "timings":
        e["timings"] = {"send": 1, "wait": 999, "receive": 1}
    elif field == "initiator":
        e["_initiator"] = {"type": "script"}
    elif field == "file":
        resp["content"]["_file"] = "body.bin"
    elif field == "pageref":
        e["pageref"] = "page_9"
    elif field == "response-mimeType":
        resp["content"]["mimeType"] = "text/plain"
    else:
        req["httpVersion"] = "h3"
    _save(tape, h)
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "missed", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"{field}: an edit off the allowlist kept the seal (exit {r.rc})\n{r.explain()}"


def test_r10_03_the_sidecars_start_url_is_sealed(tmp_path):
    """A7.5 A: where the agent starts is sealed. trumanflow.json's `start_url`, edited, breaks the seal."""
    tape, key = _transfer_tape(tmp_path)
    side = _side(tape)
    side["start_url"] = H + "/elsewhere"
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "missed", key=key)
    assert SEAL in r.stderr and r.rc == 2, f"an edited start_url kept the seal (exit {r.rc})\n{r.explain()}"


def test_r10_04_a_number_respelled_keeps_the_seal(tmp_path):
    """Eng bug 6: `time: 5` rewritten as `5.0` (what jq does when trimming) is the same number: the seal holds."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    for e in h["log"]["entries"]:
        if isinstance(e.get("time"), int):
            e["time"] = float(e["time"])
    open(os.path.join(tape, "tape.har"), "w").write(json.dumps(h))
    r = run(tmp_path, tape, _RIGHT, "--fail-on", "missed,off-script,values", key=key)
    assert SEAL not in r.stderr and r.rc == 0, f"a respelled number broke the seal\n{r.explain()}"


# ==== bug 3: a broken seal under any --fail-on ================================================================================
@pytest.mark.parametrize("flags", [("--fail-on", "missed"), ("--fail-on", "off-script"), ("--fail-on", "order"), ("--fail-on", "fields"),
                                   ("--fail-on", "query"), ("--fail-on", "folded"), ("--strict", "--fail-on", "missed")],
                         ids=lambda f: "-".join(x.strip("-") for x in f))
def test_r10_10_a_broken_seal_exits_2_under_any_fail_on(tmp_path, flags):
    """A7.5 bug 3: a tape that can't be trusted can't give a verdict: every `--fail-on` kind exits 2."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    h["log"]["entries"][1]["_resourceType"] = "Ping"
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], *flags, key=key)
    assert r.rc == 2 and SEAL in r.stderr and not traceback_in(r.stdout + r.stderr), f"{flags}: exit {r.rc}\n{r.explain()}"


def test_r10_11_fail_on_none_reports_and_exits_0(tmp_path):
    """A7.5 bug 3: with `--fail-on none`, a broken seal exits 0, with the warning on stderr and the note on the final
    line."""
    tape, key = _transfer_tape(tmp_path)
    h = _har(tape)
    h["log"]["entries"][1]["_resourceType"] = "Ping"
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], "--fail-on", "none", key=key)
    last = [ln for ln in r.stdout.strip().splitlines() if ln.strip()][-1] if r.stdout.strip() else ""
    assert r.rc == 0 and SEAL in r.stderr and "seal" in last.lower(), f"exit {r.rc}, final line {last!r}\n{r.explain()}"


# ==== bug 4: record always seals ==================================================================================================
@needs_chrome
def test_r10_12_record_with_no_redact_seals(tmp_path):
    """A7.5 bug 4: `record --no-redact` (a raw tape with trumanflow's marks) still writes a seal, creating a key if
    none exists, so the tape loads as sealed (no "broken" warning) and the right agent matches."""
    box = _Box("q")
    keyf = str(tmp_path / "k")
    try:
        async def person(port):
            import asyncio
            p = await Page.first(port)
            await p.goto(box.url + "/")
            await p.eval("document.getElementById('c').focus()")
            await p.type("lap", delay=0.25)
            await asyncio.sleep(1)
        rec = record_cli(str(tmp_path / "t"), person, "--no-redact", "--key-file", keyf)
    finally:
        box.stop()
    assert rec["rc"] == 0 and "seal" in json.dumps(rec["meta"] or {}), f"no seal on a --no-redact recording: {sorted(rec['meta'] or {})}"
    r = run(tmp_path, rec["dir"], [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/api/s?q=lap"}], "--fail-on", "missed", key=keyf)
    assert r.rc == 0 and SEAL not in r.stderr, r.explain()


# ==== bugs 1 and 2 ==================================================================================================================
def test_r10_20_no_post_data_means_no_body_whatever_bodysize_says(tmp_path):
    """Eng bug 1: a write recorded with no postData has no body. `request.bodySize` (now sealed) can't turn it into
    "no recorded body": an agent that posts a body gets a fields difference."""
    e = entry(method="POST", url=H + "/cart", body='{"ok":true}', mime="application/json", rtype="Fetch")
    e["request"]["bodySize"] = 12
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart", "json": {"quantity": 2}}], "--fail-on", "fields", key=key)
    assert r.rc == 1, f"a body against a bodiless recorded write matched\n{r.explain()}"


@pytest.mark.parametrize("path", ["/etc/hosts", "../../../../../../etc/hosts", "subdir/../../outside.txt"], ids=["absolute", "dot-dot", "nested-dot-dot"])
def test_r10_21_a_file_attachment_never_reads_outside_the_tape(tmp_path, path):
    """Eng bug 2: `response.content._file` (Playwright attachments) pointing outside the tape folder is never
    served. With the seal on `_file`, a hand-edit breaks the seal; and even on an unsealed raw HAR (redact of a
    Playwright HAR), the path is confined."""
    from driver import har as mkhar
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE-SECRET-77")
    e = entry(url=H + "/api/data", body="", mime="text/plain", rtype="Fetch")
    e["response"]["content"]["_file"] = path
    raw = tmp_path / "pw" / "raw.har"
    raw.parent.mkdir()
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), e], [0, 3]))))
    from contract_kit import tf
    out = str(tmp_path / "t")
    cp = tf("redact", str(raw), out, "--key-file", str(tmp_path / "k"))
    if cp.returncode == 2:
        return  # refused as input: fine
    assert cp.returncode == 0, cp.stderr[-400:]
    r = run(tmp_path, out, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/api/data"}], key=str(tmp_path / "k"))
    served = json.dumps(r.seen or [])
    assert "OUTSIDE-SECRET-77" not in served and "127.0.0.1\tlocalhost" not in served and "# Host Database" not in served, \
        f"_file {path} served a file outside the tape: {served[:200]}"


# ==== B: the decode-then-match engine ==================================================================================================
_CSRF = "Ab+9/Zq=Xy7+Lm2/Pw4="


@pytest.mark.parametrize("form", ["Ab%2b9%2fZq%3dXy7%2bLm2%2fPw4%3d", "Ab%252B9%252FZq%253DXy7%252BLm2%252FPw4%253D", "Ab&#43;9&#47;Zq&#61;Xy7&#43;Lm2&#47;Pw4&#61;",
                                  "Ab&#x2B;9&#x2F;Zq&#x3D;Xy7&#x2B;Lm2&#x2F;Pw4&#x3D;", "Ab&plus;9&sol;Zq&equals;Xy7&plus;Lm2&sol;Pw4&equals;", "Ab\\x2b9\\x2fZq\\x3dXy7\\x2bLm2\\x2fPw4\\x3d"],
                         ids=["lower-hex", "double-percent", "decimal-entities", "hex-entities", "named-entities", "js-hex"])
def test_r10_30_a_token_with_plus_slash_equals_in_every_escape(tmp_path, form):
    """Eng bug 7: a CSRF-style token with `+ / =` (a credential: `csrf_token`) echoed in a later page escaped every
    way. The decode-then-match engine finds it on any layer."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/form", post="csrf_token=" + quote(_CSRF, safe=""), body="{}",
                                   mime="application/json", rtype="Fetch"),
                 entry(url=H + "/next", body="<!doctype html><script>var t = \"" + form + "\";</script>", rtype="Document")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    text = _tape_text(tape)
    assert form not in text.replace("\\\\", "\\") and "Xy7" not in text.split("var t")[-1], f"the token survives as {form[:16]}..."


@pytest.mark.parametrize("link", ["/search?n%61me=Anne-Marie%20(Smith)", "/search?q=x\\x26name=Anne-Marie%20(Smith)", "/search?name=Anne-Marie%20(Smith)`",
                                  "/search?name=Anne-Marie%20(Smith)|", "/search?name=Anne-Marie%20(Smith),", "/search?name=Anne-Marie%20(Smith)]",
                                  "/search?name=Anne-Marie%20(Smith)}", "/search?name=Anne-Marie%2525252520(Smith)"],
                         ids=["escaped-name", "js-escaped-ampersand", "backtick", "pipe", "comma", "bracket", "brace", "four-percent-levels"])
def test_r10_31_url_hidden_values_in_more_spellings(tmp_path, link):
    """Eng bug 8: the name escaped (`n%61me=`), the separator JS-escaped (`\\x26name=`), the value ending at a
    backtick, `|`, `,`, `]` or `}`, or escaped four times."""
    body = "<!doctype html><script>var u = \"" + link + "\";</script>"
    es = _timed([page("/people"), entry(url=H + "/search?name=Anne-Marie%20(Smith)", body=body, rtype="Document")], [0, 2])
    tape, key = redact(tmp_path, es)
    assert "Smith" not in _tape_text(tape).split("var u")[-1], f"the hidden name survives in {link}"


@pytest.mark.parametrize("layers", [1, 2, 3, 4, 5])
def test_r10_32_up_to_five_layers(tmp_path, layers):
    """B: the normaliser decodes up to 5 layers. A credential echoed percent-encoded `layers` times (each `%` escaped
    again) is found at every depth up to 5. (Deeper is the bound, not tested as a leak.)"""
    secret = "Zq8xPw7Lm2Kd9Rt4"
    echo = "pw=" + secret.replace("Zq", "Z%71")
    for _ in range(layers - 1):
        echo = echo.replace("%", "%25")
    es = _timed([page("/a"), entry(method="POST", url=H + "/login", post="password=" + secret, body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/next", body="<!doctype html><a href=\"/x?" + echo + "\">x</a>", rtype="Document")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    assert "Pw7Lm2Kd9Rt4" not in _tape_text(tape).split("/x?")[-1], f"a {layers}-layer echo survives"


def test_r10_33_span_mapping_keeps_the_text_around_intact(tmp_path):
    """B: replacements are mapped back to raw spans and made in one pass. A JSON echo of the OTP in `\\u` escapes
    between multi-byte characters: afterwards the JSON parses, the emoji and accents around it are intact, and the
    OTP is gone in every spelling."""
    otp = "472913"
    esc = "".join(f"\\u{ord(c):04x}" for c in otp)
    body = '{"before":"café 😀","echo":"' + esc + '","after":"naïve ✓"}'
    es = _timed([page("/a"), entry(method="POST", url=H + "/otp", post='{"otp":"' + otp + '"}', post_mime="application/json", body="{}",
                                   mime="application/json", rtype="Fetch"),
                 entry(url=H + "/api/echo", body=body, mime="application/json", rtype="Fetch")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    out = json.loads(json.loads(_tape_text(tape))["log"]["entries"][2]["response"]["content"]["text"])
    assert out["before"] == "café 😀" and out["after"] == "naïve ✓" and otp not in json.dumps(out, ensure_ascii=False), out


def test_r10_34_overlapping_secrets_are_replaced_longest_first(tmp_path):
    """B: overlaps are resolved longest first. A password `Zq8xPw7Lm2` and an API key `Zq8xPw7Lm2Kd9Rt4Ys6B` (one
    contains the other) echoed in one page: neither survives, and no placeholder is cut in half."""
    pw, keyv = "Zq8xPw7Lm2", "Zq8xPw7Lm2Kd9Rt4Ys6B"
    es = _timed([page("/a"), entry(method="POST", url=H + "/login", post=f"password={pw}&api_key={keyv}", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/next", body=f"<!doctype html><p>{keyv} and {pw}</p>", rtype="Document")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    page_text = json.loads(_tape_text(tape))["log"]["entries"][2]["response"]["content"]["text"]
    assert pw not in page_text and "Kd9Rt4Ys6B" not in page_text and not re.search(r"tfredacted-[a-z]+-\d+[A-Za-z0-9]", page_text), page_text


def test_r10_35_the_inverted_boundary_over_redacts_rather_than_leaks(tmp_path):
    """B (i): a hidden value ends anywhere a word character doesn't continue it. `?name=Ann` hidden, then a link
    `/team?name=Ann-Marie`: `Ann` is replaced (over-redaction, accepted); `Annabel` (a word character continues) is
    kept whole."""
    body = "<!doctype html><a href='/team?name=Ann-Marie'>a</a><a href='/team?name=Annabel'>b</a>"
    tape, key = redact(tmp_path, _timed([page("/p"), entry(url=H + "/search?name=Ann", body=body, rtype="Document")], [0, 2]))
    text = _tape_text(tape)
    assert "name=Ann-Marie" not in text and "name=Annabel" in text, "the boundary is wrong: Ann-Marie kept or Annabel cut"


@pytest.mark.parametrize("kind,value,kept", [("personal", "Bartholomew", True), ("credential", "Pw9Zx3Lm7Qa", False)])
def test_r10_36_a_hidden_input_echo(tmp_path, kind, value, kept):
    """B (ii): a later form's hidden `<input value="...">` echo of a personal value is page text (A1.7: kept); of a
    credential, it's hidden like everywhere else."""
    field = "name" if kind == "personal" else "password"
    first = entry(url=H + f"/search?{field}={value}", body="{}", mime="application/json", rtype="Fetch") if kind == "personal" else \
        entry(method="POST", url=H + "/login", post=f"password={value}", body="{}", mime="application/json", rtype="Fetch")
    later = entry(url=H + "/form", body=f"<!doctype html><form><input type=hidden name=\"{field}\" value=\"{value}\"></form>", rtype="Document")
    tape, key = redact(tmp_path, _timed([page("/a"), first, later], [0, 3, 5]))
    survives = value in json.loads(_tape_text(tape))["log"]["entries"][2]["response"]["content"]["text"]
    assert survives == kept, f"{kind}: hidden-input echo {'removed' if kept else 'kept'}"


def test_r10_37_the_prefilter_limit_is_in_the_readme():
    """B (iii): README Limits says, in one plain sentence, that an echo which escapes ordinary letters and digits is
    found only on bodies under the stated size."""
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert re.search(r"escap[^\n]{0,200}(letters|digits)[^\n]{0,200}\d+\s?(KB|MB|kB|KiB|MiB|bytes)", text, re.I), \
        "README Limits doesn't state the prefilter size for fully escaped echoes"


def test_r10_38_the_prefilter_edge(tmp_path):
    """B (iii): a fully escaped echo (`&#52;&#55;...`, no plain letter or digit run of the secret) is found on a body
    just under the stated size. The size is read from the README; the body is padded to 90% of it."""
    text = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    m = re.search(r"escap[^\n]{0,200}(letters|digits)[^\n]{0,200}?(\d+)\s?(KB|MB|kB|KiB|MiB)", text, re.I)
    if not m:
        pytest.fail("README Limits doesn't state the prefilter size (r10_37)")
    size = int(m.group(2)) * (1024 * 1024 if m.group(3).upper().startswith("M") else 1024)
    otp = "472913"
    echo = "".join(f"&#{ord(c)};" for c in otp)
    pad = "x" * int(size * 0.9)
    es = _timed([page("/a"), entry(method="POST", url=H + "/otp", post='{"otp":"' + otp + '"}', post_mime="application/json", body="{}",
                                   mime="application/json", rtype="Fetch"),
                 entry(url=H + "/next", body=f"<!doctype html><p>{pad}</p><p>code {echo}</p>", rtype="Document")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    import html as _h
    assert otp not in _h.unescape(json.loads(_tape_text(tape))["log"]["entries"][2]["response"]["content"]["text"]), "a fully escaped echo under the size limit survives"


# ==== bugs 9 and 10 ===================================================================================================================
def test_r10_40_a_jsessionid_path_parameter_is_hidden(tmp_path):
    """Eng bug 9: `;jsessionid=<hex>` path parameters are parsed like query pairs: hidden on the tape and in printed
    URLs."""
    sid = "9F2A7C4E1B8D3F6A0C5E7B9D2F4A6C8E"
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + f"/cart;jsessionid={sid}", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    assert sid not in _tape_text(tape), "the jsessionid survives on the tape"
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/other;jsessionid={sid}"}], "--fail-on", "any", key=key)
    assert sid not in json.dumps(r.report) + r.stdout + r.stderr, "the agent's jsessionid is in the report"


def test_r10_41_a_reset_token_nested_three_levels_deep(tmp_path):
    """Eng bug 10: a reset token three levels deep in a start URL (`/a?next=/b?next=/c?next=/reset/<t>`) isn't printed."""
    tok = "rst916a8764edfd37af81875644936a"
    inner = f"/reset/{tok}"
    for p in ("/c", "/b"):
        inner = p + "?next=" + quote(inner, safe="")
    tape, key = redact(tmp_path, _timed([page("/a")], [0]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}], "--start-url", H + "/a?next=" + quote(inner, safe=""), key=key)
    assert tok not in r.stdout + r.stderr, "run printed a three-levels-deep reset token"



# ==== white-box leads on a77b35d ======================================================================================
_AK = "Zk9/QmV4aW5nL3Rlc3Qva2V5LzEyMzQ1Njc4OTA="
_SK = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"


@pytest.mark.parametrize("case", ["json-slash-accountkey", "js-underscore-stripe"])
@pytest.mark.parametrize("size", [1_000, 1_100_000], ids=["small", "over-1MB"])
def test_r10_50_a_secret_shape_with_plain_letters_in_a_large_body(tmp_path, case, size):
    """White-box (decode.FULL_SCAN_CHARS, redact._layered): over 1 MB, a body is decoded only if the raw text holds a
    plain run of a *known* value. A secret *shape* the recording never saw as a value, whose letters and digits are
    all plain and only a separator escaped (PHP's `json_encode` writes `/` as `\\/`; `\\u005f` for `_`), is then not
    found. README Limits covers only echoes that escape the letters and digits themselves."""
    if case == "json-slash-accountkey":
        body = json.dumps({"pad": "x" * size, "conn": "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=" + _AK}).replace("/", "\\/")
        mime, rtype, needle = "application/json", "Fetch", "QmV4aW5nL3Rlc3Qva2V5"
    else:
        body = "<p>" + "x" * size + "</p><script>var k='" + _SK.replace("_", "\\u005f") + "';</script>"
        mime, rtype, needle = "text/html", "Document", "4eC39HqLyjWDarjtT1zdp7dc"
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/api/cfg", body=body, mime=mime, rtype=rtype)], [0, 3]))
    assert needle not in _tape_text(tape), f"{case}: the secret survives in a {len(body)}-character body"


@pytest.mark.parametrize("edit", ["ping", "status-0"])
def test_r10_60_a_stripped_har_next_to_a_sealed_sidecar_is_broken(tmp_path, edit):
    """White-box (tape.load: `has_tape_metadata(har)` looks at the HAR only): strip every `_tf`/`_trumanflow` key and
    every placeholder from tape.har, and the tape loads as a plain HAR, unchecked, though its trumanflow.json still
    holds the seal and the tape id. Then any edit goes: the transfer relabelled `Ping` (or status 0) disappears, and
    an agent that never transfers passes the README recipe with no warning. A7.4b: stripping metadata can't skip the
    seal; the sidecar is trumanflow's own trace."""
    tape, key = _transfer_tape(tmp_path)

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if not (isinstance(k, str) and k.startswith(("_tf", "_trumanflow")))}
        return [strip(v) for v in o] if isinstance(o, list) else o
    h = json.loads(re.sub(r"tfredacted-[a-z]+-\d+", "x", json.dumps(strip(_har(tape)))))
    for e in h["log"]["entries"]:
        if e["request"]["method"] == "POST":
            if edit == "ping":
                e["_resourceType"] = "Ping"
            else:
                e["response"]["status"] = 0
    _save(tape, h)
    assert "seal" in _side(tape)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}], "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 2 and SEAL in r.stderr, f"a stripped HAR beside a sealed sidecar ran unchecked: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("addr", ["jane.doe@datasentry.io", "jane.doe@bigexample.com", "jane.doe@acmew3.org"])
def test_r10_61_a_lookalike_of_a_safe_email_domain_is_hidden(tmp_path, addr):
    """White-box (redact.SAFE_EMAIL_DOMAINS, scan._SAFE_EMAIL: a plain `endswith`): the safe list (example.com,
    sentry.io, w3.org, ...) also keeps every other domain that ends in those letters. `datasentry.io` and
    `bigexample.com` are someone else's domains: a real person's email there stays on the tape, and `scan` passes it.
    (`mail.example.com`, a subdomain of a reserved name, stays safe.) Older than this build."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/me", body="<p>Signed in as " + addr + "</p>", rtype="Document")], [0, 3]))
    assert addr not in _tape_text(tape), f"{addr} is kept as a safe address"


# ==== Codex leads on a77b35d (one read-only hunt, 15:27; each counts only as reproduced here) ==========================
_K1 = "6b" * 32  # a made-up key: 64 hex characters


def _no_redact_tape(tmp_path, es, hash_secrets=False, name="nr"):
    """What `record --no-redact` writes for these entries: its last step (record.redact_into with redact=False, as
    `record` calls it), written as a tape folder. Used where a test needs a --no-redact tape without Chrome."""
    from driver import har as mkhar

    from trumanflow.record import redact_into
    h = mkhar(*es)
    meta: dict = {}
    keyf = str(tmp_path / f"{name}.key")
    redact_into(h, meta, redact=False, fresh=True, key_file=keyf, hash_secrets=hash_secrets)
    meta.pop("_key_path", None)
    d = tmp_path / name
    d.mkdir()
    (d / "tape.har").write_text(json.dumps(h))
    (d / "trumanflow.json").write_text(json.dumps(meta))
    return str(d), keyf


def _reseal(tape, keyf):
    from trumanflow.values import find_key, seal
    side, h = _side(tape), _har(tape)
    key, why = find_key(side.get("tape_id"), keyf)
    assert key is not None, why
    seal(key, h, side)
    _save(tape, h)
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))


def test_r10_62_a_sealed_sidecar_beside_an_unrelated_har_is_broken(tmp_path):
    """Codex 1 (with N1, `r10_60`): a valid trumanflow.json next to a DevTools HAR with no trumanflow marks loads as
    a plain HAR and gives a verdict. The sidecar's seal is trumanflow's trace: exit 2."""
    from driver import har as mkhar
    tape, key = _transfer_tape(tmp_path)
    plain = mkhar(*_timed([page("/pay"), entry(url=H + "/api/ping", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    open(os.path.join(tape, "tape.har"), "w").write(json.dumps(plain))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/pay"}, {"method": "GET", "path": "/api/ping"}], "--fail-on", "any", key=key)
    assert r.rc == 2 and SEAL in r.stderr, f"a sealed sidecar beside another HAR gave a verdict: exit {r.rc}\n{r.explain()}"


def test_r10_70_an_allowlisted_response_edit_changes_a_comparison_on_a_no_redact_tape(tmp_path):
    """Codex 2 (A7.5 A): a --no-redact tape with no generated-value marks is annotated again at run time, from the
    response text, which the allowlist leaves unsealed. A UUID the page showed (`/lookup?item=<A>`) is compared;
    take it out of the page text (seal holds) and `item` becomes generated: `item=<B>` matches."""
    a, b = "3f2b8c1e-9d4a-4e7b-8a6f-1c2d3e4f5a6b", "7c9e1a2b-3d4f-4a5b-8c6d-9e0f1a2b3c4d"
    es = _timed([page("/a", f"<!doctype html><a href='/lookup?item={a}'>item</a>"),
                 entry(url=H + f"/lookup?item={a}", body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, keyf = _no_redact_tape(tmp_path, es)
    assert not any("_tfVolatile" in e or "_tfValues" in e for e in _har(tape)["log"]["entries"])
    wrong = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/lookup?item={b}"}]
    before = run(tmp_path, tape, wrong, "--fail-on", "missed,off-script,values", key=keyf, name="before")
    h = _har(tape)
    h["log"]["entries"][0]["response"]["content"]["text"] = "<!doctype html><a href='/lookup'>item</a>"
    _save(tape, h)
    after = run(tmp_path, tape, wrong, "--fail-on", "missed,off-script,values", key=keyf, name="after")
    assert before.rc == 1, f"precondition: the wrong item fails on the untouched tape\n{before.explain()}"
    assert SEAL not in after.stderr and after.rc == 1, f"an allowlisted edit let the wrong item through: exit {after.rc}\n{after.explain()}"


def test_r10_71_a_literal_bracket_key_beside_repeated_cache_busters_is_compared(tmp_path):
    """Codex 3: `?ts=1&ts=2&ts%5B9%5D=red`: two `ts` repeats are generated, but `ts[9]` is a literal key of its own.
    The repeat rule treats every `ts[N]` as a repeat, so `ts[9]=blue` matches."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/select?ts=1&ts=2&ts%5B9%5D=red", post="{}", post_mime="application/json",
                                   body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/select?ts=5&ts=6&ts%5B9%5D=blue", "json": {}}],
            "--fail-on", "off-script,values", key=key)
    assert r.rc == 1, f"ts[9]=blue matched ts[9]=red\n{r.explain()}"


def test_r10_72_no_redact_with_hash_secrets_compares_secrets(tmp_path):
    """Codex 4: `record --no-redact --hash-secrets`: the sealed `_tfHashSecrets` is written as false, overriding the
    option, so a PIN on the tape isn't compared."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/demo", post='{"pin":"1234"}', post_mime="application/json",
                                   body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, keyf = _no_redact_tape(tmp_path, es, hash_secrets=True)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/demo", "json": {"pin": "4321"}}], "--fail-on", "values", key=keyf)
    assert r.rc == 1, f"--hash-secrets on a --no-redact tape compared nothing: exit {r.rc}\n{r.explain()}"


def test_r10_73_a_respelled_body_size_keeps_the_seal_and_the_behaviour(tmp_path):
    """Codex 5: the seal compares numbers by value, so `bodySize: 1` → `1.0` keeps it; the tape must then behave the
    same. `recorded_body` checks `isinstance(size, int)`, so a NetLog write with no postData becomes "no body" and
    the agent's write is answered and classified differently."""
    es = _timed([page("/a"),
                 entry(method="POST", url=H + "/submit", body='{"answer":"A"}', mime="application/json", rtype="Fetch"),
                 entry(method="POST", url=H + "/submit", post='{"mode":"demo"}', post_mime="application/json", body='{"answer":"B"}',
                       mime="application/json", rtype="Fetch")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    first = next(e for e in h["log"]["entries"] if e["request"]["method"] == "POST" and "postData" not in e["request"])
    first["_tfFrom"] = "netlog"
    first["request"]["bodySize"] = 1
    _save(tape, h)
    _reseal(tape, key)
    agent = [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/submit", "json": {"mode": "demo"}}]
    one = run(tmp_path, tape, agent, "--fail-on", "none", key=key, name="int")
    h = _har(tape)
    next(e for e in h["log"]["entries"] if e.get("_tfFrom") == "netlog")["request"]["bodySize"] = 1.0
    _save(tape, h)
    two = run(tmp_path, tape, agent, "--fail-on", "none", key=key, name="float")

    def outcome(r):
        return {k: r.report.get(k) for k in ("verdict", "missed", "off_script", "background", "value_differences")}, json.dumps(r.seen, sort_keys=True)
    assert SEAL not in two.stderr, "precondition: 1.0 keeps the seal"
    assert outcome(one) == outcome(two), f"the same sealed tape behaves differently:\n{one.explain()}\n---\n{two.explain()}"


def test_r10_74_entry_order_doesnt_change_the_http_replay_origin(tmp_path):
    """Codex 6: the seal leaves the entries' order free (QA r8 N7), but HTTP replay picks its first origin from the
    array order. Two documents on two origins, no start URL: swapped, `/` maps to the other origin and one is missed."""
    es = _timed([entry(url="https://a.fixture.invalid/", body="<!doctype html><p>A</p>", rtype="Document"),
                 entry(url="https://b.fixture.invalid/", body="<!doctype html><p>B</p>", rtype="Document")], [0, 3])
    tape, key = redact(tmp_path, es)
    side = _side(tape)
    side.pop("start_url", None)
    json.dump(side, open(os.path.join(tape, "trumanflow.json"), "w"))
    _reseal(tape, key)
    agent = [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/_tf/b.fixture.invalid/"}]
    first = run(tmp_path, tape, agent, "--fail-on", "missed", key=key, name="as-recorded")
    h = _har(tape)
    h["log"]["entries"].reverse()
    _save(tape, h)
    second = run(tmp_path, tape, agent, "--fail-on", "missed", key=key, name="reversed")
    assert SEAL not in second.stderr, "precondition: reordering keeps the seal"
    assert (first.rc, second.rc) == (0, 0), f"as recorded exit {first.rc}, reversed exit {second.rc}\n{second.explain()}"


def test_r10_75_an_identical_agent_replays_a_redacted_jsessionid_path(tmp_path):
    """Codex 7 (bug 9's fix): `/cart;jsessionid=<hex>` is redacted inside the segment, but replay only recognises a
    placeholder that is the whole segment: the identical agent gets `unknown-path`."""
    sid = "A1b2C3d4E5f6G7h8"
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + f"/cart;jsessionid={sid}", body='{"items":[]}', mime="application/json", rtype="Fetch")], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": f"/cart;jsessionid={sid}"}], "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 0, f"the identical agent diverged on a redacted ;jsessionid path\n{r.explain()}"


def test_r10_76_a_broken_seal_lists_no_array_length_differences(tmp_path):
    """Codex 8 (A7.4a): with a broken seal no value differences are compared or listed. An array one item shorter is
    still listed (`items[1]`)."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/cart", post='{"items":["a","b"]}', post_mime="application/json",
                                   body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3])
    tape, key = redact(tmp_path, es)
    h = _har(tape)
    h["log"]["entries"][0]["request"]["headers"].append({"name": "X-Edited", "value": "1"})
    _save(tape, h)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/cart", "json": {"items": ["a"]}}], "--fail-on", "none", key=key)
    assert SEAL in r.stderr, "precondition: the seal is broken"
    assert not r.report.get("value_differences"), f"a broken seal still lists value differences: {r.report.get('value_differences')}"


def test_r10_78_a_spaced_password_echoed_with_plus_is_hidden(tmp_path):
    """Codex 10 (AC 24): a password with a space (`blue sky`) echoed form-encoded (`saved=blue+sky`) in plain text
    needs no decoding, and the raw pass looks only for the space."""
    es = _timed([page("/a"), entry(method="POST", url=H + "/login", post="password=blue+sky", body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/next", body="status=ok&saved=blue+sky", mime="text/plain", rtype="Fetch")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    assert "blue+sky" not in json.loads(_tape_text(tape))["log"]["entries"][2]["response"]["content"]["text"], "the + spelling survives"


def test_r10_79_scan_doesnt_print_the_value_it_found(tmp_path):
    """Codex 12: `scan` masks a finding's value but prints its location as the raw URL, value included."""
    from contract_kit import tf
    from driver import har as mkhar
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), entry(url=H + "/api?token=sample-only-7Qx2", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))))
    out = []
    for extra in ((), ("--json",)):
        cp = tf("scan", str(raw), *extra)
        out.append(cp.stdout + cp.stderr)
    assert not any("sample-only-7Qx2" in o for o in out), "scan printed the token it found"


def test_r10_80_a_tape_made_with_trumanflow_key_set_isnt_broken(tmp_path):
    """Codex 14: with TRUMANFLOW_KEY set (as in CI, or after an earlier tape), `redact` (and `record`, `--no-redact`
    too) makes a new random key, while `run` takes TRUMANFLOW_KEY first: the untouched tape loads as broken and,
    since A7.5, exits 2 under any `--fail-on`."""
    from contract_kit import tf
    from driver import har as mkhar
    home = tmp_path / "home"
    home.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/pay"), _post("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))))
    cp = tf("redact", str(raw), str(tmp_path / "t"), home=str(home), TRUMANFLOW_KEY=_K1)
    assert cp.returncode == 0, cp.stderr[-400:]
    r = run(tmp_path, str(tmp_path / "t"), _RIGHT, "--fail-on", "missed,off-script,values", home=str(home), TRUMANFLOW_KEY=_K1)
    assert r.rc == 0 and SEAL not in r.stderr, f"an untouched tape is broken under TRUMANFLOW_KEY: exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("size", [1_000, 1_100_000], ids=["small", "over-1MB"])
def test_r10_51_a_known_value_with_short_plain_runs_in_a_large_body(tmp_path, size):
    """Codex 11 (with N2): README Limits says that over 1 MB a hidden value is found "only if part of it appears
    unescaped". `a1-b2-c3-d4` echoed `a1%2Db2%2Dc3%2Dd4` shows every letter and digit, but the prefilter needs a
    plain run of 4."""
    pw = "a1-b2-c3-d4"
    es = _timed([page("/a"), entry(method="POST", url=H + "/login", post="password=" + pw, body="{}", mime="application/json", rtype="Fetch"),
                 entry(url=H + "/next", body="<p>" + "x" * size + "</p><p>a1%2Db2%2Dc3%2Dd4</p>", rtype="Document")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    assert "a1%2Db2%2Dc3%2Dd4" not in _tape_text(tape), f"the echo survives in a {size}-character body"
