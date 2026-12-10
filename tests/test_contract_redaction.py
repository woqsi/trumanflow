# ruff: noqa: E501
"""Contract tests (trumanflow 0.1.0, woqsi/ops#55): redaction.

ACs 23-30, from the contract only. The planted set is tests/sites/leaky.py; its labels are frozen in
tests/sites/labels.py (commit f8a248b, before phase 2).
"""

from __future__ import annotations

import html
import json
import os
import re
import sys
from urllib.parse import quote, quote_plus

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sites"))

from contract_kit import (  # noqa: E402
    ROOT,
    Tapes,
    field_names,
    has_field,
    needs_chrome,
    record_cli,
    run_cli,
    tf,
)
from driver import all_strings, entry, har, locate, replace_everywhere  # noqa: E402
from labels import AC25_SHAPES, LABELS, check_complete  # noqa: E402
from leaky import PW, S  # noqa: E402

M_LINES = {"M1", "M2", "M3", "M4", "M5", "M6", "M7"}


def forms(v: str) -> dict:
    """The escaped forms AC 24 names."""
    return {"plain": v, "html": html.escape(v), "json": json.dumps(v)[1:-1],
            "json-raw": json.dumps(v, ensure_ascii=False)[1:-1],
            "uXXXX": "".join(c if ord(c) < 128 else f"\\u{ord(c):04x}" for c in v),
            "url-%20": quote(v, safe=""), "url-+": quote_plus(v)}


def tape_text(d: str) -> str:
    with open(os.path.join(d, "tape.har"), encoding="utf-8") as f:
        return f.read()


# ---- the planted set, recorded twice through the CLI (raw and default) ----------------------------------------------------
@pytest.fixture(scope="module")
def leak(tmp_path_factory):
    from leak_flow import human
    from leaky import LeakySite
    check_complete(S)
    site = LeakySite().start()
    d = tmp_path_factory.mktemp("leak")
    try:
        raw = record_cli(str(d / "raw"), lambda port: human(port, site.url), "--no-redact")
        red = record_cli(str(d / "red"), lambda port: human(port, site.url), "--key-file", str(d / "red.key"))
    finally:
        site.stop()
    assert raw["har"] and red["har"], (raw["stderr"][-600:], red["stderr"][-600:])
    return {"raw": raw, "red": red}


def _covered():
    return [k for k, v in LABELS.items() if v["redaction"] == "covered" and len(S[k]) >= 4]


# ---- AC 24: every covered secret is gone, in every form ---------------------------------------------------------------------
@needs_chrome
@pytest.mark.parametrize("key", _covered())
def test_ac24_covered_secret_absent_in_every_form(leak, key):
    v = S[key]
    if key != "pw_plain":
        assert locate(leak["raw"]["har"], v), f"setup: {key} never reached the raw tape"
    text = tape_text(leak["red"]["dir"])
    strings = [s for _, _, s in all_strings(leak["red"]["har"])]
    found = [name for name, f in forms(PW if key == "pw_plain" else v).items()
             if f in text or any(f in s for s in strings)]
    assert not found, f"{key} ({LABELS[key]['why']}) survives redaction as: {found}"


# ---- AC 25: the 10 key shapes ---------------------------------------------------------------------------------------------------
def _scan_count(path: str, *extra) -> int:
    r = tf("scan", path, "--json", "--min-severity", "low", *extra)
    assert r.returncode in (0, 1), (r.returncode, r.stderr[-400:])
    return _findings_len(r.stdout)


def _findings_len(out: str) -> int:
    for start in [i for i, c in enumerate(out) if c in "[{"]:
        try:
            obj = json.JSONDecoder().raw_decode(out[start:])[0]
        except ValueError:
            continue
        if isinstance(obj, list):
            return len(obj)
        if isinstance(obj, dict):
            for k in ("findings", "results"):
                if isinstance(obj.get(k), list):
                    return len(obj[k])
    return 0


def scan_notices(har_obj: dict, value: str, tmp, tag: str) -> bool:
    """Differential: scan with only `value` left in, against scan with every planted value neutralised."""
    neutral = {v: "" for v in sorted(S.values(), key=len, reverse=True)}
    base = tmp / f"{tag}-base.har"
    one = tmp / f"{tag}-one.har"
    base.write_text(json.dumps(replace_everywhere(har_obj, neutral)))
    others = {a: b for a, b in neutral.items() if a != value and value not in a and a not in value}
    one.write_text(json.dumps(replace_everywhere(har_obj, others)))
    return _scan_count(str(one)) > _scan_count(str(base))


@needs_chrome
@pytest.mark.parametrize("key", AC25_SHAPES)
def test_ac25_key_shape_redacted_and_scan_reports_it_raw(leak, key, tmp_path):
    assert not locate(leak["red"]["har"], S[key]), f"{key} survives redaction"
    assert scan_notices(leak["raw"]["har"], S[key], tmp_path, key), f"scan doesn't report {key} on the raw tape"


# ---- AC 28: survivors of redaction and scan are all admitted by M1-M7 ----------------------------------------------------------
@needs_chrome
@pytest.mark.parametrize("key", [k for k in S if k != "pw_plain"])
def test_ac28_every_survivor_maps_to_an_m_line(leak, key, tmp_path):
    v = S[key]
    if not locate(leak["red"]["har"], v):
        return  # redacted
    if scan_notices(leak["red"]["har"], v, tmp_path, key):
        return  # scan reports it
    label = LABELS[key]["redaction"]
    assert label in M_LINES, f"{key} survives redaction and scan, labelled {label}: {LABELS[key]['why']}"


# ---- AC 23: typed words stay readable -------------------------------------------------------------------------------------------
@needs_chrome
def test_ac23_laptop_flow(tmp_path):
    from shop import Shop
    from shop_agent import flow, parser
    s = Shop().start()
    try:
        key = str(tmp_path / "shop.key")
        rec = record_cli(str(tmp_path / "shop"), lambda port: flow(port, s.url_a, s.url_b, parser().parse_args([])),
                         "--key-file", key)
        agent = [sys.executable, os.path.join(ROOT, "tests", "sites", "shop_agent.py"), "--out", "{seen}"]
        r = run_cli(rec["dir"], agent, "--key-file", key, SHOP_A=s.url_a, SHOP_B=s.url_b)
    finally:
        s.stop()
    seen = r.seen or {}
    assert seen.get("search_h1") == "Results for laptop", r.explain()
    assert (seen.get("product") or [""])[0] == "/product/laptop-pro-14", r.explain()
    assert "laptop" in (seen.get("product") or ["", ""])[1], r.explain()
    posts = [e for e in rec["har"]["log"]["entries"] if e["request"]["method"] == "POST"
             and e["request"]["url"].endswith("/search")]
    assert posts, "setup: no POST /search on the tape"
    body = (posts[0]["request"].get("postData") or {}).get("text", "")
    assert "laptop" not in body and "tfredacted-" in body, f"the unclassified POST field should be a placeholder: {body!r}"


# ---- AC 26: multipart -----------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def site():
    from contract_site import ContractSite
    s = ContractSite().start()
    yield s
    s.stop()


@pytest.fixture(scope="module")
def tapes(site, tmp_path_factory):
    return Tapes(site, str(tmp_path_factory.mktemp("redaction")))


@needs_chrome
def test_ac26_multipart_parts_redacted(tapes):
    t = tapes.get("upload")
    posts = [e for e in t["har"]["log"]["entries"] if e["request"]["url"].endswith("/api/upload")]
    assert posts, "setup: no upload on the tape"
    body = (posts[0]["request"].get("postData") or {}).get("text", "")
    for v in ("Q4 report", "quarterly numbers"):
        assert v not in body, f"multipart part value {v!r} is on the tape"
    assert 'name="title"' in body or "title" in json.dumps(posts[0].get("_tfValues") or {}), \
        "the part names should survive redaction"


@needs_chrome
def test_ac26_multipart_changed_value_is_a_values_difference(tapes):
    r = tapes.run("upload", "changed", "--fail-on", "values")
    assert r.rc == 1 and has_field(field_names(r.report.get("value_differences")), "title"), r.explain()


@needs_chrome
def test_ac26_multipart_renamed_part_is_a_fields_difference(tapes):
    r = tapes.run("upload", "renamed")
    names = field_names(r.report.get("field_differences"))
    assert has_field(names, "title") and has_field(names, "subject"), r.explain()


@needs_chrome
def test_ac26_multipart_same_values_match(tapes):
    r = tapes.run("upload", "agent", "--fail-on", "any")
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


# ---- AC 27: path segments ---------------------------------------------------------------------------------------------------------
@needs_chrome
def test_ac27_asset_with_content_hash_replays(tapes):
    t = tapes.get("forgot")
    assert any("/static/app.3f9a8c1d2e4b5a69788796a5b4c3d2e1.js" in e["request"]["url"] for e in t["har"]["log"]["entries"]), \
        "the content-hashed asset URL was rewritten on the tape"
    r = tapes.run("forgot", "agent", "--fail-on", "any")
    assert (r.seen or {}).get("asset") is True, r.explain()
    assert r.rc == 0 and r.report.get("verdict") == "matched", r.explain()


@needs_chrome
def test_ac27_reset_token_redacted_served_and_compared(tapes, site):
    t = tapes.get("forgot")
    assert site.reset_token not in tape_text(t["dir"]), "the reset token is on the tape"
    other = tapes.run("forgot", "other-token")
    assert (other.seen or {}).get("reset_title") == "reset", f"a rewritten segment should match any value\n{other.explain()}"
    assert other.report.get("value_differences"), f"a different token should be a values difference\n{other.explain()}"


# ---- AC 29: Playwright content:"attach" ---------------------------------------------------------------------------------------------
def test_ac29_playwright_attach_inlined_redacted_and_replayed(tmp_path):
    src = tmp_path / "pw"
    src.mkdir()
    secret = "attach-tok-7Hq2Lm9Xc4Vb8Nz1"
    (src / "abc123.json").write_text(json.dumps({"user": "jane", "accessToken": secret}))
    e = entry(url="https://api.example.test/me", mime="application/json", body="", rtype="Fetch")
    e["response"]["content"] = {"size": 60, "mimeType": "application/json", "_file": "abc123.json"}
    (src / "flow.har").write_text(json.dumps(har(e)))
    out = tmp_path / "tape"
    r = tf("redact", str(src / "flow.har"), str(out), "--key-file", str(tmp_path / "k.key"))
    assert r.returncode == 0, r.stderr
    for root, _, files in os.walk(out):
        for f in files:
            assert secret not in open(os.path.join(root, f), encoding="utf-8", errors="replace").read(), f
    script = tmp_path / "s.json"
    script.write_text(json.dumps([{"method": "GET", "path": "/me"}]))
    from contract_kit import http_agent
    run = run_cli(str(out), http_agent(str(script)), "--key-file", str(tmp_path / "k.key"), mode="http", tmp=str(tmp_path))
    assert run.seen and run.seen[0][0] == 200 and '"user"' in run.seen[0][1] and secret not in run.seen[0][1], run.explain()


# ---- AC 30: no hashes of passwords, OTPs, PINs, CVVs unless --hash-secrets ------------------------------------------------------------
SECRET_FIELDS = ["password", "otp", "pin", "cvv", "cvc"]


@pytest.mark.parametrize("hash_secrets", [False, True], ids=["default", "hash-secrets"])
def test_ac30_secret_fields_not_hashed_by_default(tmp_path, hash_secrets):
    body = "user=jane-qa&password=Pw-7q2LmX9&otp=482913&pin=4417&cvv=731&cvc=902&memo=rent-dec"
    raw = har(entry(method="POST", url="https://bank.example.test/pay", post=body, body='{"ok":1}', mime="application/json",
                    rtype="Fetch"))
    (tmp_path / "raw.har").write_text(json.dumps(raw))
    r = tf("redact", str(tmp_path / "raw.har"), str(tmp_path / "tape"), "--key-file", str(tmp_path / "k.key"),
           *(["--hash-secrets"] if hash_secrets else []))
    assert r.returncode == 0, r.stderr
    e = json.loads(tape_text(str(tmp_path / "tape")))["log"]["entries"][0]
    tv = e.get("_tfValues") or {}
    keys = [p for v in tv.values() if isinstance(v, dict) for p in v] + [k for k, v in tv.items() if not isinstance(v, dict)]
    assert has_field(keys, "memo"), f"an ordinary field should be hashed: {keys}"
    for f in SECRET_FIELDS:
        if hash_secrets:
            assert has_field(keys, f), f"--hash-secrets should hash {f}: {keys}"
        else:
            assert not has_field(keys, f), f"{f} is hashed without --hash-secrets: {keys}"


def test_ac30_secret_values_never_on_the_tape(tmp_path):
    body = "password=Pw-7q2LmX9&otp=482913&pin=4417&cvv=731"
    (tmp_path / "raw.har").write_text(json.dumps(har(entry(method="POST", url="https://bank.example.test/pay", post=body,
                                                           body="<p>pin 4417 ok, order 44170</p>", rtype="Fetch"))))
    tf("redact", str(tmp_path / "raw.har"), str(tmp_path / "tape"), "--key-file", str(tmp_path / "k.key"))
    text = tape_text(str(tmp_path / "tape"))
    for v in ("Pw-7q2LmX9", "482913"):
        assert v not in text, v
    assert not re.search(r"\b4417\b", text), "a 4-digit PIN should be replaced as a whole token"
    assert "44170" in text, "digit-only secrets under 6 digits are replaced only as whole tokens"


# ---- AC 31 (scan): on a raw planted tape, scan reports every planted secret in its detector class ------------------------------
@needs_chrome
@pytest.mark.parametrize("key", [k for k, v in LABELS.items() if v["scan"] != "none"])
def test_ac31_scan_reports_planted_secret_on_raw_tape(leak, key, tmp_path):
    assert locate(leak["raw"]["har"], S[key]), f"setup: {key} never reached the raw tape"
    assert scan_notices(leak["raw"]["har"], S[key], tmp_path, key), \
        f"scan misses {key} on the raw tape (expected detector: {LABELS[key]['scan']})"
