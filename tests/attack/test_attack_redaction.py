"""Attacks on redaction and `scan` (QA review findings #7-#13).

Re-pointed to the 0.1.0 contract (woqsi/ops#55): §3.2 coverage, with survivors allowed only where the README's
"what redaction misses" box (M1-M7) admits them, under the label map frozen in tests/sites/labels.py. The scan side
of this (AC 28, AC 31) is in tests/test_contract_redaction.py.

The leaky site (tests/sites/leaky.py) plants made-up secrets in places redaction might miss. For each one we
check it reached the raw tape (otherwise the attack proves nothing), then that the default tape doesn't hold it.
"""

from __future__ import annotations

import pytest
from driver import locate
from labels import LABELS
from leaky import CATEGORY, S

pytestmark = pytest.mark.chrome

# Request-side credentials: sent by the browser on every replay-able request. README: "tokens", "auth headers",
# "every request form value". These stay hard failures whatever the contract says about page text.
REQUEST_SIDE = {
    "path_token": "password-reset token in a URL path",
    "frag_token": "OAuth #access_token= in a URL fragment",
    "ls_token": "token sent in a custom X-Client-Auth header",
    "gql_inline_pw": "password literal inside a GraphQL mutation body",
    "gql_get_key": "API key in GraphQL GET variables",
    "gql_get_ssn": "SSN in GraphQL GET variables",
}
def _request_parts(har):
    for e in har["log"]["entries"]:
        req = e["request"]
        yield e["_index"], "url", req.get("url", "")
        for h in req.get("headers", []):
            yield e["_index"], f"header {h.get('name')}", h.get("value", "")
        for q in req.get("queryString", []):
            yield e["_index"], f"query {q.get('name')}", q.get("value", "")
        pd = req.get("postData") or {}
        yield e["_index"], "body", pd.get("text", "") or ""
        for p in pd.get("params", []) or []:
            yield e["_index"], f"param {p.get('name')}", p.get("value", "") or ""


# pw_plain never appears verbatim on any tape: the browser always sends it encoded (pw_url_encoded, pw_json_escaped).
SKIP = {"pw_plain"}


def _cases():
    """Covered and UNLISTED secrets must be gone. Secrets the README admits it misses (M1-M7, frozen in
    tests/sites/labels.py) may survive: those cases are xfail, so a survivor is visible but not a failure."""
    for k in S:
        if k in SKIP:
            continue
        lab = LABELS[k]["redaction"]
        marks = [pytest.mark.xfail(strict=False, reason=f"admitted by README miss {lab}")] if lab.startswith("M") else []
        yield pytest.param(k, marks=marks, id=k)


@pytest.mark.parametrize("key", list(REQUEST_SIDE), ids=list(REQUEST_SIDE))
def test_request_side_secret_is_redacted(leak, key):
    v = S[key]
    assert any(v in s for _, _, s in _request_parts(leak["raw"])), f"setup: {key} never reached a raw request"
    left = [(i, w) for i, w, s in _request_parts(leak["red"]) if v in s]
    assert not left, f"{REQUEST_SIDE[key]} survives redaction in the request: {left[:3]}"


@pytest.mark.parametrize("key", list(_cases()))
def test_planted_secret_is_not_on_default_tape(leak, key):
    v = S[key]
    assert locate(leak["raw"], v), f"setup: {key} never reached the raw tape"
    left = locate(leak["red"], v)
    assert not left, f"{key} ({CATEGORY[key]}, label {LABELS[key]['redaction']}) survives redaction at {left[:3]}"


def test_scan_exit_code_on_a_leaky_tape(leak):
    from driver import tf
    r = tf("scan", leak["red_dir"])
    assert r.returncode == 1, r.stdout


def test_redaction_counts_are_reported(leak):
    assert leak["meta_red"]["redacted"], "trumanflow.json should say what was redacted"
    assert leak["meta_raw"]["redacted"] is None
