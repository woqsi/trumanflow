# ruff: noqa: E501
"""Contract tests (trumanflow 0.1.0, woqsi/ops#55): `scan` with checks of its own.

ACs 32-34 (AC 31 is in test_contract_redaction.py, next to the planted recording). From the contract only.
"""

from __future__ import annotations

import glob
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "sites"))

from contract_kit import ROOT, needs_chrome, record_cli, tf, tf_env  # noqa: E402
from driver import entry, har  # noqa: E402
from leaky import S  # noqa: E402

GHP = "gh" + "p_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


def scan(path, *extra, home=None):
    return tf("scan", path, *extra, home=home)


# ---- AC 32: nothing at medium or above on clean tapes; no false positives on operationName or keep-fields ----------------------
def test_ac32_quotes_tape_is_clean():
    r = scan(os.path.join(ROOT, "examples", "quotes-toscrape", "tape"))
    assert r.returncode == 0, r.stdout[-1500:]


@pytest.mark.parametrize("redact_first", [True], ids=["redacted"])
def test_ac32_books_tape_is_clean(tmp_path, redact_first):
    src = os.path.join(ROOT, "tests", "fixtures", "books-toscrape.har")
    target = src
    if redact_first:
        r = tf("redact", src, str(tmp_path / "tape"), "--key-file", str(tmp_path / "k.key"))
        assert r.returncode == 0, r.stderr[-600:]
        target = str(tmp_path / "tape")
    r = scan(target)
    assert r.returncode == 0, r.stdout[-1500:]


@needs_chrome
def test_ac32_demo_shop_tape_is_clean(tmp_path):
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from agent import flow
    from demo_site import DemoSite
    site = DemoSite().start()
    try:
        rec = record_cli(str(tmp_path / "shop"), lambda port: flow(port, site.url + "/"), "--key-file", str(tmp_path / "k.key"))
    finally:
        site.stop()
    assert rec["rc"] == 0, rec["stderr"][-600:]
    r = scan(rec["dir"])
    assert r.returncode == 0, r.stdout[-1500:]


def test_ac32_operation_name_and_keep_fields_never_flagged(tmp_path):
    raw = har(entry(url="https://api.example.test/graphql?operationName=Me&variables=%7B%7D", mime="application/json",
                    body="{}", rtype="Fetch"),
              entry(method="POST", url="https://api.example.test/note", post="ticket_ref=TCK8Qw3Lm7Zx2Vb9Nr5Hs1&title=hello",
                    body='{"ticket_ref":"TCK8Qw3Lm7Zx2Vb9Nr5Hs1"}', mime="application/json", rtype="Fetch"))
    (tmp_path / "raw.har").write_text(json.dumps(raw))
    r = tf("redact", str(tmp_path / "raw.har"), str(tmp_path / "tape"), "--keep-field", "ticket_ref",
           "--key-file", str(tmp_path / "k.key"))
    assert r.returncode == 0, r.stderr
    s = scan(str(tmp_path / "tape"), "--min-severity", "low")
    out = s.stdout + s.stderr
    assert "operationName" not in out and "ticket_ref" not in out, out[-1200:]


# ---- AC 33: scan stands alone when redaction's patterns are emptied --------------------------------------------------------------
SHAPES = {k: v for k, v in S.items() if k.startswith("key_")}
SHAPES["key_pem"] = "-----" + "BEGIN RSA PRIVATE KEY-----\n" + S["key_pem"] + "\n-----END RSA PRIVATE KEY-----"
SHAPES["key_pg_url_pw"] = f"postgres://app:{S['key_pg_url_pw']}@db.internal:5432/app"
SHAPES["key_azure"] = f"DefaultEndpointsProtocol=https;AccountName=x;AccountKey={S['key_azure']}"

EMPTY_REDACTION = r"""
import re, sys
import trumanflow.redact as R
never = re.compile(r"(?!x)x")
for name, val in list(vars(R).items()):
    if isinstance(val, re.Pattern):
        setattr(R, name, never)
    elif isinstance(val, (list, tuple)) and val and all(isinstance(x, re.Pattern) for x in val):
        setattr(R, name, type(val)())
from trumanflow.cli import main
sys.exit(main(["scan", sys.argv[1]]))
"""


@pytest.mark.parametrize("key", list(SHAPES))
def test_ac33_scan_finds_key_shapes_without_redaction_patterns(tmp_path, key):
    p = tmp_path / "k.har"
    p.write_text(json.dumps(har(entry(url="https://api.example.test/debug", mime="application/json", rtype="Fetch",
                                      body=json.dumps({"name": "CFG", "value": SHAPES[key]})))))
    r = subprocess.run([sys.executable, "-c", EMPTY_REDACTION, str(p)], env=tf_env(), capture_output=True, text=True,
                       timeout=60, cwd=ROOT)
    assert r.returncode == 1, f"{key}: scan found nothing once redaction's patterns were emptied\n{r.stdout[-400:]}{r.stderr[-400:]}"


def test_ac33_scan_module_does_not_import_redaction():
    files = [f for f in glob.glob(os.path.join(ROOT, "src", "trumanflow", "**", "*.py"), recursive=True)
             if os.path.basename(f).startswith("scan") or os.sep + "scan" + os.sep in f]
    assert files, "no scan module found"
    for f in files:
        src = open(f, encoding="utf-8").read()
        assert "from .redact import" not in src and "from trumanflow.redact import" not in src \
            and "import trumanflow.redact" not in src and "from . import redact" not in src, f


# ---- AC 34: every HAR field that can hold a value -----------------------------------------------------------------------------------
def _fields_cases():
    base = lambda: entry(url="https://api.example.test/x", body="{}", mime="application/json", rtype="Fetch")  # noqa: E731
    cases = {}
    e = base()
    e["request"]["headers"] = [{"name": "X-Debug-Value", "value": GHP}]
    cases["request-header"] = e
    e = base()
    e["response"]["headers"] = [{"name": "Content-Type", "value": "application/json"}, {"name": "X-Echo", "value": GHP}]
    cases["response-header"] = e
    e = base()
    e["request"]["cookies"] = [{"name": "pref", "value": GHP}]
    cases["request-cookies"] = e
    e = base()
    e["response"]["cookies"] = [{"name": "pref", "value": GHP}]
    cases["response-cookies"] = e
    e = base()
    e["request"]["queryString"] = [{"name": "v", "value": GHP}]
    cases["queryString"] = e
    e = base()
    e["request"]["method"] = "POST"
    e["request"]["postData"] = {"mimeType": "application/json", "text": json.dumps({"v": GHP})}
    cases["postData.text"] = e
    e = base()
    e["request"]["method"] = "POST"
    e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded", "params": [{"name": "v", "value": GHP}]}
    cases["postData.params"] = e
    e = base()
    e["response"]["content"]["text"] = json.dumps({"v": GHP})
    cases["response-content"] = e
    e = base()
    import base64
    e["response"]["content"].update({"text": base64.b64encode(json.dumps({"v": GHP}).encode()).decode(), "encoding": "base64"})
    cases["response-content-base64"] = e
    e = base()
    e["_resourceType"] = "WebSocket"
    e["_webSocketMessages"] = [{"type": "receive", "time": 1, "opcode": 1, "data": json.dumps({"v": GHP})}]
    cases["websocket-frame"] = e
    return cases


@pytest.mark.parametrize("where", list(_fields_cases()))
def test_ac34_scan_checks_every_field(tmp_path, where):
    p = tmp_path / "t.har"
    p.write_text(json.dumps(har(_fields_cases()[where])))
    r = scan(str(p))
    assert r.returncode == 1, f"scan missed a key shape in {where}\n{r.stdout[-500:]}"
