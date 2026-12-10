# ruff: noqa: E501
"""Round 14 attacks (woqsi/ops#57) on `98d2292`: members of each class Eng says is closed (round 13's six and the
build review's four) that the fixes may not reach."""

from __future__ import annotations

import json
import os
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from contract_kit import tf, traceback_in  # noqa: E402
from driver import entry  # noqa: E402
from driver import har as mkhar  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import _timed  # noqa: E402

SECRET = "Hunter2abcXyz9"


def _post_json(path, obj):
    return entry(method="POST", url=H + path, post=json.dumps(obj), post_mime="application/json", body='{"ok":1}', mime="application/json", rtype="Fetch")


# ==== class 1: credential names in every shape =====================================================================
@pytest.mark.parametrize("how", [
    "json-object-under-password", "json-object-under-secret", "json-object-under-token", "json-deep-under-password",
    "query-dotted-under-password", "query-dotted-under-token", "query-dotted-under-secret", "query-dotted-user-password", "form-dotted-under-password", "graphql-vars-under-password",
    "multipart-bracketed", "json-list-of-objects-under-password",
])
def test_r14_01_a_credential_under_a_credential_key_is_hidden(tmp_path, how):
    """Credential names in more framework shapes than bracket notation: a JSON object under `password` (change-
    password APIs: `{"password": {"current": …, "new": …}}`), deeper nesting, dotted query and form names
    (`password.new=`, `user.password=`), GraphQL variables, a bracketed multipart name, and a list of objects. The
    value never stays on the tape."""
    if how == "json-object-under-password":
        e = _post_json("/account/password", {"password": {"current": SECRET, "new": "NewPass8abcQ"}})
    elif how == "json-object-under-secret":
        e = _post_json("/apps", {"client_secret": {"value": SECRET}})
    elif how == "json-object-under-token":
        e = _post_json("/session", {"token": {"value": SECRET, "kind": "refresh"}})
    elif how == "json-deep-under-password":
        e = _post_json("/account", {"user": {"password": {"attributes": {"plain": SECRET}}}})
    elif how == "query-dotted-under-password":
        e = entry(url=H + f"/q?password.new={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "query-dotted-under-token":
        e = entry(url=H + f"/q?token.value={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "query-dotted-under-secret":
        e = entry(url=H + f"/q?client_secret.current={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "query-dotted-user-password":
        e = entry(url=H + f"/q?user.password={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "form-dotted-under-password":
        e = entry(method="POST", url=H + "/f", post=f"password.new={SECRET}&password.confirm={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "graphql-vars-under-password":
        e = _post_json("/graphql", {"query": "mutation C($p: PwInput!) { changePassword(input: $p) { ok } }",
                                    "variables": {"password": {"old": SECRET, "new": "NewPass8abcQ"}}})
    elif how == "multipart-bracketed":
        b = "----qa1"
        body = (f'--{b}\r\nContent-Disposition: form-data; name="user[password][]"\r\n\r\n{SECRET}\r\n--{b}--\r\n')
        e = entry(method="POST", url=H + "/m", post=body, post_mime=f"multipart/form-data; boundary={b}", body="{}", mime="application/json", rtype="Fetch")
    else:
        e = _post_json("/bulk", {"passwords": [{"label": "wifi", "value": SECRET}]})
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    assert SECRET not in _tape_text(tape), f"{how}: the credential is on the tape"


# ==== class 2: hidden values nothing can compare ============================================================================
@pytest.mark.parametrize("where", ["query-email", "json-email", "query-personal-name", "path-email"])
def test_r14_10_a_hidden_personal_value_is_compared(tmp_path, where):
    """A personal value hidden on the tape (an email or a name) is compared by its hash (A1.7). The wrong one is a
    difference under `--fail-on values`, on a fresh tape."""
    if where == "query-email":
        rec, agent = entry(url=H + "/u?email=jane.doe%40acme-corp.io", body="{}", mime="application/json", rtype="Fetch"), {"method": "GET", "path": "/u?email=mallory%40evil-corp.io"}
    elif where == "json-email":
        rec, agent = _post_json("/invite", {"to": "jane.doe@acme-corp.io"}), {"method": "POST", "path": "/invite", "json": {"to": "mallory@evil-corp.io"}}
    elif where == "query-personal-name":
        rec, agent = entry(url=H + "/u?name=Bartholomew", body="{}", mime="application/json", rtype="Fetch"), {"method": "GET", "path": "/u?name=Mallory"}
    else:
        rec, agent = _post_json("/api/users/jane.doe@acme-corp.io/delete", {}), {"method": "POST", "path": "/api/users/mallory@evil-corp.io/delete", "json": {}}
    tape, key = redact(tmp_path, _timed([page("/a"), rec], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, agent], "--fail-on", "off-script,values", key=key)
    assert r.rc == 1, f"{where}: the wrong value matched\n{r.explain()}"


@pytest.mark.parametrize("second", ["new-key-file", "no-key"])
def test_r14_11_after_a_reseal_that_drops_hashes_values_runs_exit_2(tmp_path, second):
    """README: "Resealed with any other key (a new or different --key-file, or when none you hold verifies the seal),
    its value hashes are dropped, redact says so, and a run that needs values exits 2 rather than skip them." A hidden
    personal query value (`?name=`), resealed with a new key file or with no key at all, then a run with
    `--fail-on values`: exit 2, not a silent pass for another name."""
    keys = tmp_path / "keys"
    keys.mkdir()
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), entry(url=H + "/u?name=Bartholomew", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))))
    assert tf("redact", str(raw), str(tmp_path / "t1"), "--key-file", str(tmp_path / "k1")).returncode == 0
    extra = ["--key-file", str(tmp_path / "k2")] if second == "new-key-file" else []
    cp = tf("redact", str(tmp_path / "t1" / "tape.har"), str(tmp_path / "t2"), *extra, TRUMANFLOW_KEY_DIR=str(keys))
    assert cp.returncode == 0, cp.stderr[-300:]
    assert "dropped" in (cp.stdout + cp.stderr).lower(), f"redact didn't say the marks were dropped: {cp.stdout[-300:]}"
    k = str(tmp_path / "k2") if second == "new-key-file" else None
    r = run(tmp_path, str(tmp_path / "t2"), [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/u?name=Mallory"}], "--fail-on", "values",
            key=k, TRUMANFLOW_KEY_DIR=str(keys))
    assert r.rc == 2, f"{second}: exit {r.rc}, values_checked {r.report.get('values_checked')}\n{r.explain()}"


# ==== class 3: entry paths for every command ===================================================================================
@pytest.mark.parametrize("cmd", ["run", "scan", "key", "redact"])
def test_r14_20_a_linked_tape_folder_behaves_like_the_folder(tmp_path, cmd):
    """A symlink to a tape folder (`tapes/current -> tapes/2026-12-09`) behaves exactly like the folder for every
    command: run verifies the seal, scan and key give the same output, redact reseals keeping the tape's key."""
    tape, key = redact(tmp_path, _timed([page("/pay"), _post_json("/api/transfer", {"to": "acct-7781", "amount": "25.00"})], [0, 3]))
    link = tmp_path / "current"
    os.symlink(tape, link)
    if cmd == "run":
        from test_attack_round7 import _RIGHT, SEAL
        r = run(tmp_path, str(link), _RIGHT, "--fail-on", "missed,off-script,values", key=key)
        assert r.rc == 0 and SEAL not in r.stderr, r.explain()
    elif cmd in ("scan", "key"):
        a = tf(cmd, tape, *(["--key-file", key] if cmd == "key" else []))
        b = tf(cmd, str(link), *(["--key-file", key] if cmd == "key" else []))
        assert (a.returncode, a.stdout.replace(tape, "T")) == (b.returncode, b.stdout.replace(str(link), "T")), (a.stdout[-300:], b.stdout[-300:], b.stderr[-300:])
    else:
        cp = tf("redact", str(link / "tape.har"), str(tmp_path / "again"), "--key-file", key)
        assert cp.returncode == 0 and "dropped" not in (cp.stdout + cp.stderr).lower(), cp.stdout[-400:] + cp.stderr[-300:]


# ==== class 4: GraphQL shapes and mixed multisets ============================================================================
@pytest.mark.parametrize("q", [
    "operationName=Me&variables=null",
    "operationName=Me&variables=%7B%22a%22%3Anull%7D",
    "operationName=Me&variables=%7B%22a%22%3A%7B%22b%22%3A%7B%7D%7D%7D",
    "operationName=Me&extensions=%7B%22persistedQuery%22%3A%7B%22version%22%3A1%2C%22sha256Hash%22%3A%22ecf4edb46db40b5132295c0291d62fb65d6759a9eedfa4d5d612dd5ec54a6b38%22%7D%7D",
    "operationName=Me&variables=%5B%5D",
    "operationName=Me&variables=%7B%22ids%22%3A%5B1%2C%221%22%2Cnull%2Ctrue%2C%7B%7D%5D%7D",
], ids=["null", "null-member", "nested-empty", "persisted-query", "top-level-list", "mixed-list"])
def test_r14_30_graphql_get_shapes_replay_and_compare(tmp_path, q):
    """GraphQL GET shapes beyond `variables={}`: `null`, a null member, nested empties, Apollo's persisted-query
    `extensions`, a top-level list, a list of mixed types. The identical agent matches with no internal error."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/graphql?" + q, body='{"data":{"me":null}}', mime="application/json", rtype="Fetch")], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/graphql?" + q}], "--fail-on", "missed,off-script,values", key=key)
    assert r.rc == 0 and not traceback_in(r.stdout + r.stderr), f"exit {r.rc}\n{r.explain()}"


@pytest.mark.parametrize("agent,want", [
    ([None, True, {"k": 1}, "1", 1, [2]], 1),
    ([1, "1", None, True, {"k": 1}, [3]], 1),
    (["1", 1, None, True, {"k": 1}, [2]], 0),
    (["a", "b"], None),
    (["1", 1, None, True, {"k": 1}, [2], None], 1),
], ids=["reordered", "nested-list-changed", "string-number-swapped", "control-strings", "extra-member"])
def test_r14_31_a_mixed_type_multiset_body(tmp_path, agent, want):
    """A JSON array of mixed types (number, string, null, bool, object, list) in a write. JSON arrays in bodies are
    compared in order (a reordered array of strings differs too: the control), so a reordered, changed or longer
    array is a difference under `--fail-on values`; `"1"` and `1` are equal by the contract, so swapping them isn't;
    nothing crashes on the mixed types."""
    rec = [1, "1", None, True, {"k": 1}, [2]] if want is not None else ["b", "a"]
    want = 1 if want is None else want
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/tags", {"tags": rec})], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/tags", "json": {"tags": agent}}], "--fail-on", "values", key=key)
    assert r.rc == want and not traceback_in(r.stdout + r.stderr), f"exit {r.rc}, wanted {want}\n{r.explain()}"


# ==== Antigravity leads on 98d2292 (one read-only pass on a scratch copy, 9 Dec 21:3x; each counts only as reproduced) ====
def _values(tape):
    h = json.loads(_tape_text(tape))
    return [e.get("_tfValues") or {} for e in h["log"]["entries"]]


@pytest.mark.parametrize("body", [{"password": {"first": SECRET, "second": SECRET}}, {"reg": {"plainPassword": {"first": SECRET}}},
                                  {"password": [{"first": SECRET}]}], ids=["object", "deep-object", "list-of-objects"])
def test_r14_40_a_nested_credential_isnt_hashed_without_hash_secrets(tmp_path, body):
    """Antigravity 1 (AC 30): a credential has no `_tfValues` entry unless `--hash-secrets` (a keyed hash of a short
    password can be brute-forced). A value nested under a credential key reads by its leaf (`first`) and is hashed."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/account", body)], [0, 3]))
    hashed = [p for v in _values(tape) for p in (v.get("body") or {})]
    assert not hashed, f"credential values hashed without --hash-secrets: {hashed}"


@pytest.mark.parametrize("how", ["form-user-password-confirm", "query-user-pin-value", "multipart-dotted"])
def test_r14_41_a_dotted_credential_parent_with_an_echo(tmp_path, how):
    """Antigravity 2: dotted names with a credential in the middle (`user.password.confirm`, `user.pin.value`) in a form,
    a query or a multipart body, echoed in the next page: the value is on neither."""
    if how == "form-user-password-confirm":
        e = entry(method="POST", url=H + "/register", post=f"user.password.confirm={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    elif how == "query-user-pin-value":
        e = entry(url=H + f"/verify?user.pin.value={SECRET}", body="{}", mime="application/json", rtype="Fetch")
    else:
        b = "----qa2"
        e = entry(method="POST", url=H + "/m", post=f'--{b}\r\nContent-Disposition: form-data; name="user.password.confirm"\r\n\r\n{SECRET}\r\n--{b}--\r\n',
                  post_mime=f"multipart/form-data; boundary={b}", body="{}", mime="application/json", rtype="Fetch")
    echo = entry(url=H + "/next", body=f"<!doctype html><p>{SECRET}</p>", rtype="Document")
    tape, key = redact(tmp_path, _timed([page("/a"), e, echo], [0, 3, 5]))
    assert SECRET not in _tape_text(tape), f"{how}: the credential is on the tape"


@pytest.mark.parametrize("how", ["query-access-key", "json-private-key"])
def test_r14_42_hyphenated_key_names_are_credentials(tmp_path, how):
    """Antigravity 3: `access_key`, `accesskey`, `private_key` are credentials, but `access-key` and `private-key`
    (hyphenated, as some APIs and HTML forms write them) aren't: the value stays on the tape."""
    secret = "MyRawSecretKey1234"
    if how == "query-access-key":
        e = entry(url=H + f"/api?access-key={secret}", body="{}", mime="application/json", rtype="Fetch")
    else:
        e = _post_json("/keys", {"private-key": secret})
    echo = entry(url=H + "/next", body=f"<!doctype html><p>key: {secret}</p>", rtype="Document")
    tape, key = redact(tmp_path, _timed([page("/a"), e, echo], [0, 3, 5]))
    assert secret not in _tape_text(tape), f"{how}: the key is on the tape"


def test_r14_43_scan_finds_a_nested_credential(tmp_path):
    """Antigravity 4 (AC 31): `scan` reports a credential-named value in JSON; nested under the credential key
    (`{"password": {"first": …}}`) it reads only the leaf name and reports nothing."""
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), _post_json("/account", {"password": {"first": SECRET}})], [0, 3]))))
    cp = tf("scan", str(raw), "--json")
    found = json.loads(cp.stdout) if cp.stdout.strip().startswith("[") else []
    assert found, f"scan found nothing (exit {cp.returncode}): {cp.stdout[:200]}"


@pytest.mark.parametrize("field,post", [("user[notes]", "user[notes][0]={s}&x=1"), ("user[notes]", "user[notes][first]={s}&x=1"),
                                        ("notes", None)], ids=["nested-index", "nested-name", "json-list"])
def test_r14_44_redact_field_covers_what_is_under_it(tmp_path, field, post):
    """Antigravity 5: `--redact-field NAME` makes the field secret everywhere, including the values under it: a form
    `user[notes][0]` or `user[notes][first]` under `--redact-field user[notes]`, and a JSON list under `--redact-field notes`."""
    s = "Zq7Secret1Note"
    if post:
        e = entry(method="POST", url=H + "/f", post=post.format(s=s), body="{}", mime="application/json", rtype="Fetch")
    else:
        e = _post_json("/f", {"notes": [s]})
    echo = entry(url=H + "/next", body=f"<!doctype html><p>{s}</p>", rtype="Document")
    tape, key = redact(tmp_path, _timed([page("/a"), e, echo], [0, 3, 5]), "tape", "--redact-field", field)
    assert s not in _tape_text(tape), f"--redact-field {field}: the value is on the tape"


def test_r14_45_ignore_field_takes_a_bracketed_name(tmp_path):
    """Antigravity 6: the report's own hint (`--ignore-field NAME`) for a form field `user[notes]` doesn't work: the
    option is parsed to `user["notes"]` and never matches the wire name, so the difference stays (false FAIL)."""
    tape, key = redact(tmp_path, _timed([page("/a"), entry(method="POST", url=H + "/f", post="user%5Bnotes%5D=first&x=1", body="{}", mime="application/json", rtype="Fetch")], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/f", "form": {"user[notes]": "second", "x": "1"}}],
            "--fail-on", "values", "--ignore-field", "user[notes]", key=key)
    assert r.rc == 0, f"--ignore-field user[notes] didn't clear the difference\n{r.explain()}"


def test_r14_46_redact_field_on_graphql_variables(tmp_path):
    """Antigravity 7: `--redact-field variables.notes` on a GraphQL GET (`variables={"notes": …}`): the walk inside
    `variables` uses an empty prefix, so the field's name never matches and the value stays on the tape."""
    s = "TopSecretNote123"
    q = "operationName=Q&variables=" + __import__("urllib.parse").parse.quote(json.dumps({"notes": s}))
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/graphql?" + q, body="{}", mime="application/json", rtype="Fetch")], [0, 3]),
                       "tape", "--redact-field", "variables.notes")
    assert s not in _tape_text(tape), "--redact-field variables.notes left the value"


def test_r14_47_a_reset_email_resealed_with_a_new_key(tmp_path):
    """Antigravity 8 (README: a reseal with another key drops value hashes, and a run that needs values exits 2): an
    email after `/reset/` is re-hidden on reseal as if the placeholder text were the secret, and hashed. Then an
    identical agent gets a values difference, and values read as checked."""
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a"), entry(url=H + "/reset/jane.doe@acme-corp.io", body="<p>reset</p>", rtype="Document")], [0, 3]))))
    assert tf("redact", str(raw), str(tmp_path / "t1"), "--key-file", str(tmp_path / "k1")).returncode == 0
    assert tf("redact", str(tmp_path / "t1" / "tape.har"), str(tmp_path / "t2"), "--key-file", str(tmp_path / "k2")).returncode == 0
    (tmp_path / "k2").exists() or pytest.skip("no new key written")
    r = run(tmp_path, str(tmp_path / "t2"), [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/reset/jane.doe@acme-corp.io"}],
            "--fail-on", "values", key=str(tmp_path / "k2"))
    assert r.rc == 2, f"exit {r.rc} (values_checked {r.report.get('values_checked')}): wanted 2, values that can't be compared\n{r.explain()}"


def test_r14_48_a_secret_with_a_slash_in_a_path_replays(tmp_path):
    """Antigravity 9: a token holding `/` (`Abc123xyz9Q/Def456uvw8Z`) used as path segments is hidden as one placeholder,
    so the tape's path has fewer segments than the agent's identical URL: `unknown-path`, a false FAIL."""
    tok = "Abc123xyz9Q/Def456uvw8Z"
    es = _timed([page("/a"), entry(method="POST", url=H + "/login", post="user=ann", body=json.dumps({"token": tok}), mime="application/json", rtype="Fetch"),
                 entry(method="POST", url=H + f"/files/{tok}/view", post="{}", post_mime="application/json", body='{"ok":1}', mime="application/json", rtype="Fetch")], [0, 3, 5])
    tape, key = redact(tmp_path, es)
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/login", "form": {"user": "ann"}},
                             {"method": "POST", "path": f"/files/{tok}/view", "json": {}}], "--fail-on", "missed,off-script", key=key)
    assert r.rc == 0, f"the identical agent diverged\n{r.explain()}"
