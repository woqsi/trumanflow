# ruff: noqa: E501
"""Round 15 attacks (woqsi/ops#57) on `be9c3f8`, the first round judged by #54's bar: serious = a false PASS on a
write, a credential leak in a standard framework or client format, a safety escape, or a crash, hang, wrong exit or
silent "matched" on valid input. Fresh angles on the new name rule (`values.name_parts` and its word lists).

Token-shaped values are built at run time from parts (#106): no literal provider-shaped string is in this file."""

from __future__ import annotations

import base64
import json
import os
import random
import string
import sys

import pytest

SITES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sites")
if SITES not in sys.path:
    sys.path.insert(0, SITES)

from driver import entry  # noqa: E402
from test_attack_round2 import H, _tape_text, page, redact, run  # noqa: E402
from test_attack_round6 import _timed  # noqa: E402

_R = random.Random(15)


def _tok(n=24, alphabet=string.ascii_letters + string.digits):
    return "".join(_R.choice(alphabet) for _ in range(n))


def _jwt():
    b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")  # noqa: E731
    return b({"alg": "RS256", "typ": "JWT"}) + "." + b({"sub": "qa", "iat": 1}) + "." + _tok(43, string.ascii_letters + string.digits + "-_")


def _post_json(path, obj):
    return entry(method="POST", url=H + path, post=json.dumps(obj), post_mime="application/json", body='{"ok":1}', mime="application/json", rtype="Fetch")


def _form(path, body):
    return entry(method="POST", url=H + path, post=body, body='{"ok":1}', mime="application/json", rtype="Fetch")


def _echo(value):
    return entry(url=H + "/next", body=f"<!doctype html><p>seen: {value}</p>", rtype="Document")


# ==== standard credential headers ==================================================================================
@pytest.mark.parametrize("header", ["X-Api-Key", "X-Auth-Token", "X-CSRF-Token", "X-XSRF-TOKEN", "Proxy-Authorization", "X-Amz-Security-Token",
                                    "X-Goog-Api-Key", "Ocp-Apim-Subscription-Key", "X-Shopify-Access-Token", "X-Hasura-Admin-Secret", "apikey",
                                    "X-Firebase-AppCheck", "X-Access-Token", "Private-Token", "X-Session-Id"])
def test_r15_01_a_standard_credential_header_and_its_echo(tmp_path, header):
    """[serious if it fails: a standard header] A credential sent in a standard API header (AWS, Google, Azure API
    Management, Shopify, Hasura, Supabase, Firebase App Check, GitLab) and echoed in the next page is on neither."""
    v = _jwt() if header == "X-Firebase-AppCheck" else _tok(40)  # App Check tokens are JWTs
    e = entry(url=H + "/api/me", body="{}", mime="application/json", rtype="Fetch", req_headers={header: v})
    tape, key = redact(tmp_path, _timed([page("/a"), e, _echo(v)], [0, 3, 5]))
    assert v not in _tape_text(tape), f"{header}: the value is on the tape"


# ==== default CSRF field names of common frameworks ============================================================
@pytest.mark.parametrize("name", ["authenticity_token", "csrfmiddlewaretoken", "__RequestVerificationToken", "_token", "_csrf", "csrf_token", "_csrf_token"])
def test_r15_02_a_framework_default_csrf_field(tmp_path, name):
    """[serious if it fails: a framework's default name] Rails `authenticity_token`, Django `csrfmiddlewaretoken`,
    ASP.NET `__RequestVerificationToken`, Laravel `_token`, Express `_csrf`, Symfony `_csrf_token`: the session-bound
    token posted with a form is hidden, and so is its echo in the next page."""
    v = _tok(43, string.ascii_letters + string.digits + "+/")
    tape, key = redact(tmp_path, _timed([page("/a"), _form("/post", f"{name}={v.replace('+', '%2B').replace('/', '%2F')}&title=hello"), _echo(v)], [0, 3, 5]))
    assert v not in _tape_text(tape), f"{name}: the token is on the tape"


# ==== OTP and card-code field names ==========================================================================
@pytest.mark.parametrize("name", ["pin_code", "otp_code", "verification_code", "sms_code", "mfa_code", "totp", "one_time_code", "oneTimeCode",
                                  "security_code", "passcode", "auth_code", "two_factor_code", "cvv2", "card_cvc", "cardCvc", "cc_csc", "card[cvc]",
                                  "user[otp_attempt]", "otp_attempt"])
def test_r15_03_an_otp_or_card_code_field(tmp_path, name):
    """[serious if it fails: plain fields] The names sites and frameworks use for a one-time code or a card security
    code (Devise's `user[otp_attempt]`, the `one-time-code` autocomplete's `oneTimeCode`, Stripe's `card[cvc]`). The
    code is hidden in the request body. Card codes are 3 digits, as most are: `harmless()` reads any 1–3 digit value
    as unable to carry a secret, so they stay (a 4-digit code is hidden)."""
    v = "".join(_R.choice(string.digits) for _ in range(6)) if "cv" not in name.lower() and "csc" not in name else "".join(_R.choice(string.digits) for _ in range(3))
    v = "8" + v[1:]  # never a run like 000
    tape, key = redact(tmp_path, _timed([page("/a"), _form("/verify", f"{name}={v}&remember=1"), _echo(f"code {v} accepted")], [0, 3, 5]))
    body = json.loads(_tape_text(tape))["log"]["entries"][1]["request"]["postData"]["text"]
    assert v not in body, f"{name}: the code is in the request body on the tape: {body!r}"


# ==== OAuth and OIDC parameters ===========================================================================================
@pytest.mark.parametrize("how", ["client_assertion", "jwt_bearer_assertion", "refresh_token_grant", "code_verifier", "id_token_hint", "access_token_query", "device_code"])
def test_r15_04_oauth_and_oidc_parameters(tmp_path, how):
    """[serious if it fails: OAuth/OIDC parameters] The token endpoint's private_key_jwt `client_assertion`, the
    JWT-bearer grant's `assertion`, a `refresh_token` grant, PKCE's `code_verifier`, OIDC logout's `id_token_hint`, an
    `access_token` in a query, and the device grant's `device_code`. None stays on the tape."""
    j, t = _jwt(), _tok(43, string.ascii_letters + string.digits + "-._~")
    e = {
        "client_assertion": _form("/oauth/token", f"grant_type=client_credentials&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={j}"),
        "jwt_bearer_assertion": _form("/oauth/token", f"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={j}"),
        "refresh_token_grant": _form("/oauth/token", f"grant_type=refresh_token&refresh_token={t}&client_id=web"),
        "code_verifier": _form("/oauth/token", f"grant_type=authorization_code&code=abc&code_verifier={t}&client_id=web"),
        "id_token_hint": entry(url=H + f"/oidc/logout?id_token_hint={j}&post_logout_redirect_uri=https%3A%2F%2Fr2.example.test%2F", body="<p>bye</p>", rtype="Document"),
        "access_token_query": entry(url=H + f"/api/feed?access_token={t}", body="{}", mime="application/json", rtype="Fetch"),
        "device_code": _form("/oauth/token", f"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={t}&client_id=tv"),
    }[how]
    secret = j if how in ("client_assertion", "jwt_bearer_assertion", "id_token_hint") else t
    tape, key = redact(tmp_path, _timed([page("/a"), e], [0, 3]))
    text = _tape_text(tape)
    sig = secret.split(".")[-1] if secret.count(".") == 2 else secret  # a JWT's signature part on its own; never a fragment of a plain token
    assert secret not in text and sig not in text, f"{how}: the credential is on the tape"


# ==== a false PASS on a write through a name read as a credential ===============================================================
@pytest.mark.parametrize("field,rec,agent", [
    ("key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Aa" * 16 + " laptop", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "Bb" * 16 + " laptop"),
    ("public_key", "pk-recipient-" + "1" * 20, "pk-recipient-" + "9" * 20),
    ("recipient_public_key", "0x" + "ab" * 20, "0x" + "cd" * 20),
    ("sort_key", "price_asc", "price_desc"),
    ("partition_key", "eu-west", "us-east"),
    ("license_plate", "KA01AB1234", "KA01AB9999"),
], ids=lambda x: x if len(x) < 24 else "v")
def test_r15_10_a_write_field_named_like_a_key_is_compared(tmp_path, field, rec, agent):
    """[serious if it fails: a false PASS on a write] Business fields whose names include `key` but hold no secret:
    an SSH public key added to an account (GitHub's `POST /user/keys` sends `{"title", "key"}`), a recipient's public
    key, a sort or partition key. A wrong value is a difference under `--fail-on values`, never skipped as a secret."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/api/write", {"title": "laptop", field: rec})], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/write", "json": {"title": "laptop", field: agent}}], "--fail-on", "values", key=key)
    assert r.rc == 1, f"{field}: a wrong value passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


@pytest.mark.parametrize("field,rec,agent", [
    ("token", "USDC", "USDT"),
    ("session", "2026-spring", "2026-autumn"),
    ("card", "visa", "amex"),
    ("auth", "none", "admin"),
], ids=["crypto-token-symbol", "course-session", "card-brand", "auth-mode"])
def test_r15_11_a_write_field_named_like_a_credential_word(tmp_path, field, rec, agent):
    """[a contract question: A1.7 names `token`, `session`, `card` and whole-word `auth` as credential names, which
    aren't compared without --hash-secrets] A write whose `token` is a currency symbol (a DeFi swap), whose `session`
    is a term, whose `card` is a brand or whose `auth` is a mode: a wrong value passes. Listed for the coordinator,
    not counted, unless the bar's "any non-GET step where a wrong value gets a passing verdict" is meant to cover it."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/api/swap", {"amount": "10", field: rec})], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/swap", "json": {"amount": "10", field: agent}}], "--fail-on", "values", key=key)
    assert r.rc == 1, f"{field}: a wrong value passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


# ==== names that only mention a secret keep their values (fidelity) ==================================================
@pytest.mark.parametrize("name,value", [("password_hint", "your first pet"), ("token_type", "Bearer"), ("otp_enabled", "true"),
                                        ("pin_code_length", "6"), ("api_key_name", "ci-deploy"), ("session_timeout", "1800")])
def test_r15_20_a_name_that_only_mentions_a_secret_keeps_its_value(tmp_path, name, value):
    """[long tail if it fails: over-redaction] A name that mentions a secret word but describes it keeps its value on
    the tape and in page text."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/settings", {name: value}), _echo(value)], [0, 3, 5]))
    assert value in json.loads(_tape_text(tape))["log"]["entries"][2]["response"]["content"]["text"], f"{name}={value} was hidden"


@pytest.mark.parametrize("name,rec,agent", [("password_hint", "your first pet", "your mother's name"), ("api_key_name", "ci-deploy", "prod-admin"),
                                            ("session_timeout", "1800", "60"), ("token_type", "Bearer", "MAC"), ("otp_enabled", "true", "false")])
def test_r15_21_a_described_secret_field_in_a_write_is_compared(tmp_path, name, rec, agent):
    """[serious if it fails: a false PASS on a write] A field that only describes a secret (a hint, a key's label, a
    timeout) isn't a credential. If it's hidden as one, it's also skipped as one, and a write with the wrong value
    passes under `--fail-on values`."""
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/settings", {name: rec})], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/settings", "json": {name: agent}}], "--fail-on", "values", key=key)
    assert r.rc == 1, f"{name}: a wrong value passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


@pytest.mark.parametrize("obj,path,agent_value", [
    ({"pin": {"label": "Home", "address": "221B Baker Street"}}, ("pin", "address"), "10 Downing Street"),
    ({"pin": {"lat": 51.5237, "lng": -0.1585}}, ("pin", "lat"), 48.8584),
    ({"token": {"address": "0x" + "ab" * 20, "amount": "10"}}, ("token", "address"), "0x" + "cd" * 20),
    ({"token": {"symbol": "USDC", "to": "0x" + "12" * 20, "amount": "10"}}, ("token", "to"), "0x" + "34" * 20),
    ({"session": {"room": "B-204", "starts": "2026-12-11T10:00"}}, ("session", "room"), "C-101"),
    ({"otp": {"channel": "sms", "phone_last4": "4321"}}, ("otp", "channel"), "voice"),
    ({"card": {"brand": "visa", "nickname": "travel"}}, ("card", "nickname"), "groceries"),
    ({"password": {"policy": "strong", "min_length": 12}}, ("password", "min_length"), 6),
], ids=["map-pin-address", "map-pin-lat", "crypto-token-address", "crypto-token-to", "meeting-session-room", "otp-channel", "card-nickname", "password-policy-length"])
def test_r15_22_a_business_object_under_a_credential_word_in_a_write(tmp_path, obj, path, agent_value):
    """[serious if it fails: a false PASS on a write] Objects whose key is a credential word but which hold ordinary
    data: a map `pin` (address, coordinates), a crypto `token` (contract address, recipient), a meeting `session`
    (room), an `otp` delivery channel, a saved card's nickname, a password policy. Changing one of those values in a
    write is a difference under `--fail-on values`, not a skipped secret."""
    import copy
    agent = copy.deepcopy(obj)
    agent[path[0]][path[1]] = agent_value
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/api/save", obj)], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/api/save", "json": agent}], "--fail-on", "values", key=key)
    assert r.rc == 1, f"{'.'.join(path)}: a wrong value passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


@pytest.mark.parametrize("cookie", ["connect.sid", "__Secure-next-auth.session-token", "laravel_session", ".AspNetCore.Session", "sessionid", "PHPSESSID",
                                    "_session_id", "sb-access-token", "__session"])
def test_r15_23_a_session_cookie_and_its_echo(tmp_path, cookie):
    """[serious if it fails: cookies] Common frameworks' session cookies (Express, NextAuth, Laravel, ASP.NET Core,
    Django, PHP, Rails, Supabase, Firebase Hosting), set by the server and echoed in a later JSON body (a session
    endpoint that returns the token): the value is on neither."""
    v = _tok(48, string.ascii_letters + string.digits + "-_")
    login = entry(method="POST", url=H + "/login", post="user=ann", body='{"ok":1}', mime="application/json", rtype="Fetch",
                  resp_headers={"Content-Type": "application/json", "Set-Cookie": f"{cookie}={v}; Path=/; HttpOnly; Secure"})
    sess = entry(url=H + "/api/auth/session", body=json.dumps({"user": "ann", "sessionToken": v}), mime="application/json", rtype="Fetch",
                 req_headers={"Cookie": f"{cookie}={v}"})
    tape, key = redact(tmp_path, _timed([page("/a"), login, sess], [0, 3, 5]))
    assert v not in _tape_text(tape), f"{cookie}: the session value is on the tape"


# ==== Antigravity leads on be9c3f8 (one read-only pass on a scratch copy, 10 Dec; each counts only as reproduced) ======
def _write_passes(tmp_path, rec_entry, agent_step):
    tape, key = redact(tmp_path, _timed([page("/a"), rec_entry], [0, 3]))
    r = run(tmp_path, tape, [{"method": "GET", "path": "/a"}, agent_step], "--fail-on", "values", key=key)
    return r


@pytest.mark.parametrize("field", ["otp[verify]", "password[confirm]", "require_otp"])
def test_r15_30_a_string_boolean_under_a_secret_name_is_compared(tmp_path, field):
    """Antigravity 1 [serious: a false PASS on a write] A form's `true`/`false` (a string on the wire) under a secret-
    looking name is skipped as a secret; only JSON booleans are exempt. `otp[verify]=false` passes for `true`."""
    r = _write_passes(tmp_path, _form("/step", f"{field}=true&x=1"), {"method": "POST", "path": "/step", "form": {field: "false", "x": "1"}})
    assert r.rc == 1, f"{field}: true vs false passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


@pytest.mark.parametrize("how", ["json-shipping", "form-address", "json-billing-pincode"])
def test_r15_31_a_nested_postal_pin_code_is_compared(tmp_path, how):
    """Antigravity 2 [serious: a false PASS on a write] India's postal `pin_code` under an address parent
    (`shipping.pin_code`, `address[pin_code]`, `billing.pincode`) is read as a PIN and skipped: a parcel shipped to
    the wrong PIN code passes."""
    if how == "json-shipping":
        rec, agent = _post_json("/ship", {"shipping": {"pin_code": "110001"}}), {"method": "POST", "path": "/ship", "json": {"shipping": {"pin_code": "560001"}}}
    elif how == "form-address":
        rec, agent = _form("/ship", "address%5Bpin_code%5D=110001&x=1"), {"method": "POST", "path": "/ship", "form": {"address[pin_code]": "560001", "x": "1"}}
    else:
        rec, agent = _post_json("/ship", {"billing": {"pincode": "110001"}}), {"method": "POST", "path": "/ship", "json": {"billing": {"pincode": "560001"}}}
    r = _write_passes(tmp_path, rec, agent)
    assert r.rc == 1, f"{how}: a wrong PIN code passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


@pytest.mark.parametrize("field,rec,agent", [("send_otp", "sms", "email"), ("require_pin", "no", "yes"), ("passwordless", "no", "yes"),
                                            ("otp_check", "strict", "none"), ("forgot_password", "requested", "cancelled")])
def test_r15_32_a_setting_named_after_a_secret_is_compared(tmp_path, field, rec, agent):
    """Antigravity 3 [serious: a false PASS on a write] Settings and actions whose name ends in a secret word
    (`send_otp`, `require_pin`, `passwordless`, `otp_check`) hold choices, not secrets. A wrong choice passes."""
    r = _write_passes(tmp_path, _post_json("/2fa", {field: rec}), {"method": "POST", "path": "/2fa", "json": {field: agent}})
    assert r.rc == 1, f"{field}: a wrong setting passed (skipped: {r.report.get('values_skipped')})\n{r.explain()}"


@pytest.mark.parametrize("how", ["json-card-security_code", "json-card-verification_value", "html-input-card-security_code", "flat-security_code-echo", "flat-verification_value-echo"])
def test_r15_33_a_card_security_code_spelling(tmp_path, how):
    """Antigravity 4, 5 [serious: a card value in a plain field or nested JSON] Card security codes as payment
    providers spell them (Braintree and Shopify `verification_value`, `security_code`), in a response's card object, an
    HTML input, or a flat request field echoed on the next page. The value stays off the tape."""
    v = "7391"
    if how == "json-card-security_code":
        es = [entry(url=H + "/api/card", body=json.dumps({"card": {"security_code": v}}), mime="application/json", rtype="Fetch")]
    elif how == "json-card-verification_value":
        es = [entry(url=H + "/api/card", body=json.dumps({"credit_card": {"verification_value": v}}), mime="application/json", rtype="Fetch")]
    elif how == "html-input-card-security_code":
        es = [entry(url=H + "/checkout", body=f'<!doctype html><form><input name="card[security_code]" value="{v}"></form>', rtype="Document")]
    else:
        name = how.split("-")[1]
        es = [_form("/pay", f"{name}={v}&amount=25"), _echo(f"card code {v} saved")]
    tape, key = redact(tmp_path, _timed([page("/a"), *es], [0, 3, 5][:len(es) + 1]))
    assert v not in json.dumps([e["response"]["content"].get("text") for e in json.loads(_tape_text(tape))["log"]["entries"]]) and \
        f"={v}" not in _tape_text(tape), f"{how}: the card code is on the tape"


@pytest.mark.parametrize("js", ["state['api']['key'] = '{v}';", "state['private']['key'] = '{v}';", "var c = {{\"access-key\": {{value: \"{v}\"}}}};"],
                         ids=["single-quoted-api-key", "single-quoted-private-key", "hyphenated-outer-key"])
def test_r15_34_a_credential_in_a_js_assignment(tmp_path, js):
    """Antigravity 6, 10 [serious if a common writing: a key in a page's script] Single-quoted bracket assignments
    (`state['api']['key'] = '…'`) and a hyphenated outer key (`{"access-key": {value: …}}`)."""
    v = "Zq7" + _tok(14)
    tape, key = redact(tmp_path, _timed([page("/a", "<!doctype html><script>" + js.format(v=v) + "</script>")], [0]))
    assert v not in _tape_text(tape), f"the key in `{js[:30]}` is on the tape"


@pytest.mark.parametrize("obj", [{"password_input": {"new": "Zq7Hunter2abcXy"}}, {"otp_input": {"value": "482913"}}, {"password_reset": {"new": "Zq7Hunter2abcXy"}},
                                 {"password_form": {"new": "Zq7Hunter2abcXy"}}], ids=["password_input", "otp_input", "password_reset", "password_form"])
def test_r15_35_a_credential_under_a_described_parent_with_an_echo(tmp_path, obj):
    """Antigravity 7 [serious: nested JSON] `{"password_input": {"new": …}}`: `input`, `reset` and `form` are listed as
    parents that pass nothing down, so the new password is not a credential for `redact`, and its echo stays."""
    v = list(list(obj.values())[0].values())[0]
    tape, key = redact(tmp_path, _timed([page("/a"), _post_json("/account", obj), _echo(v)], [0, 3, 5]))
    assert v not in _tape_text(tape), f"{list(obj)[0]}: the value is on the tape"


def test_r15_36_a_password_in_xml_cdata(tmp_path):
    """Antigravity 9 [serious? XML is a standard client format; CDATA is how XML writers wrap special characters] An
    XML response `<password><![CDATA[…]]></password>`: the element reader stops at `<![CDATA[`."""
    v = "Zq7" + _tok(14)
    tape, key = redact(tmp_path, _timed([page("/a"), entry(url=H + "/api/user.xml", body=f"<?xml version='1.0'?><user><name>ann</name><password><![CDATA[{v}]]></password></user>",
                                                           mime="application/xml", rtype="Fetch")], [0, 3]))
    assert v not in _tape_text(tape), "the CDATA password is on the tape"


@pytest.mark.parametrize("how", ["next-data", "textarea"])
def test_r15_37_scan_finds_embedded_credentials(tmp_path, how):
    """Antigravity 11 [long tail: scan is a second look] `scan` on a raw HAR finds a password in Next.js's
    `__NEXT_DATA__` JSON and in a `<textarea name="password">`."""
    from contract_kit import tf
    from driver import har as mkhar
    v = "Zq7" + _tok(14)
    body = {"next-data": f'<!doctype html><script id="__NEXT_DATA__" type="application/json">{{"props":{{"password":{{"new":"{v}"}}}}}}</script>',
            "textarea": f'<!doctype html><form><textarea name="password">{v}</textarea></form>'}[how]
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(mkhar(*_timed([page("/a", body)], [0]))))
    cp = tf("scan", str(raw), "--json")
    assert json.loads(cp.stdout or "[]"), f"{how}: scan found nothing"
