"""Redaction (contract §3): ACs 23, 24, 25 (redaction half), 26, 27, 29, 30. Every secret here is made up."""

import copy
import html
import json
import re
from urllib.parse import quote, quote_plus

import pytest
from helpers import entry, har

from trumanflow.cli import main
from trumanflow.diff import diff
from trumanflow.redact import redact_har
from trumanflow.tape import Tape
from trumanflow.values import new_key

S = "https://shop.example.test"
PW = 'hunter2"qu/oted"ü-PW'

KEYS = {  # the 10 shapes 0.1 drafts missed (QA #11), fake but the right shape
    "aws_secret": "wJalrXUtnFEMI/" "K7MDENG/bPxRfiCYEXAMPLEKEY",
    "huggingface": "h" "f_AbCdEfGhIjKlMnOpQrStUvWxYz01234567",
    "gitlab": "gl" "pat-AbCdEfGhIjKlMnOpQrSt",
    "npm": "np" "m_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "sendgrid": "S" "G.AbCdEfGhIjKlMnOpQrStUv.WxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz012",
    "twilio": "S" "K0123456789abcdef0123456789abcdef",
    "stripe_whsec": "wh" "sec_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "slack_webhook": "https://hooks." "slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "pem": ("-----BEG" "IN PRIVATE KEY-----\nMI" "IEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7FakeFake\n"
            "-----E" "ND PRIVATE KEY-----"),
    "azure": "AzKey0123456789AbCdEfGhIjKlMnOpQrStUvWxYz+/==",
}
PLANTED = {
    "path_token": "rst9f3c2a7d18b64e0a5c9d2f7b1e3a8c6",
    "frag_token": "atk5Lq8ZpW2nR7vX4mC9bT1yH6",
    "header_token": "lst6Op2Qr8St4Uv1Wx7Yz3Ab9",
    "gql_password": "gqlPw4Wx8Yz2Ab6Cd1Ef5",
    "gql_ssn": "078-05-1120",
    "gql_key": "ggk6Uv0Wx4Yz8Ab2Cd7Ef1Gh5",
    "mp_secret": "mpn5Kl9Mn3Op7Qr2St6Uv0Wx4",
    "resp_accesskey": "rak5Qr1St7Uv3Wx9Yz4Ab8Cd2",
    "resp_refresh": "rrf9Ef3Gh7Ij2Kl8Mn4Op1Qr6",
    "resp_privkey": "rpk4St8Uv2Wx6Yz1Ab5Cd9Ef3",
    "resp_client_secret": "rcs7Gh1Ij5Kl9Mn3Op8Qr2St6",
    "resp_es": "res3Uv7Wx1Yz5Ab9Cd4Ef8Gh2",
    "resp_ru": "rru8Ij2Kl6Mn1Op5Qr9St3Uv7",
    "attr_key": "attr4Hn8Jm2Kl6Pq9Rs3Tv7Wx1",
    "hidden_key": "hid3Ab7Cd1Ef5Gh9Ij2Kl6Mn4",
    "js_email": "jane.roe@corp-mail.test",
    "card_double": "5555  5555  5555  4444",
    "card_dots": "4012.8888.8888.1881",
    "password": PW,
    "short_pin": "4821",
    **KEYS,
}


def planted_har():
    p = PLANTED
    page = (f'<div data-api-key="{p["attr_key"]}">cfg</div><input type="hidden" name="api_key" value="{p["hidden_key"]}">'
            f'<p>Card {p["card_double"]} or {p["card_dots"]}</p>'
            f'<p>You typed {html.escape(PW)}</p><a href="/search?echo={quote(PW, safe="")}">x</a>'
            f'<a href="/s?e={quote_plus(PW)}">y</a><p>pin {p["short_pin"]} of 482100 items</p>')
    resp = json.dumps({"accessKey": p["resp_accesskey"], "refresh": p["resp_refresh"],
                       "credentials": {"privateKey": p["resp_privkey"]}, "client_secret": p["resp_client_secret"],
                       "contraseña": p["resp_es"], "токен": p["resp_ru"], "echo": PW,
                       # neutral names, so only the key's shape can give it away
                       "debug": [v if k != "azure" else f"DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={v};"
                                 for k, v in KEYS.items()]}, ensure_ascii=True)
    gql = 'mutation { login(email: "x@corp-mail.test", password: "' + p["gql_password"] + '") { ok } }'
    variables = json.dumps({"ssn": p["gql_ssn"], "apiKey": p["gql_key"]})
    mp = ('--BB\r\nContent-Disposition: form-data; name="api_token"\r\n\r\n' + p["mp_secret"] +
          '\r\n--BB\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello\r\n--BB--\r\n')
    return har(
        entry("POST", f"{S}/login", post=f"username=demo&password={quote_plus(PW)}&pin={p['short_pin']}", status=302),
        entry(url=f"{S}/account", body=page),
        entry(url=f"{S}/reset/{p['path_token']}", body="<p>reset</p>"),
        entry(url=f"{S}/cb#access_token={p['frag_token']}&state=1", body="<p>cb</p>"),
        entry(url=f"{S}/api/me", rtype="Fetch", mime="application/json", body=resp,
              req_headers={"X-Client-Auth": p["header_token"]}),
        entry("POST", f"{S}/graphql", post=json.dumps({"query": gql}), post_mime="application/json", rtype="Fetch",
              mime="application/json", body="{}"),
        entry(url=f"{S}/graphql?operationName=Me&variables={quote(variables)}", rtype="Fetch", mime="application/json",
              body="{}"),
        entry("POST", f"{S}/upload", post=mp, post_mime="multipart/form-data; boundary=BB", rtype="Fetch", body="ok"),
        entry(url=f"{S}/app.js", rtype="Script", mime="application/javascript",
              body=f'var support = "{p["js_email"]}"; var build = 2026;'),
    )


def forms(v):
    return {v, html.escape(v), json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=True)[1:-1], quote(v, safe=""), quote_plus(v)}


# ---- AC 24, 25 ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(PLANTED))
def test_ac24_planted_secrets_are_gone_in_every_form(name):
    h, _ = redact_har(planted_har(), key=new_key())
    text = json.dumps(h, ensure_ascii=False)
    if name == "short_pin":  # a short PIN is replaced only as a whole token
        assert "482100 items" in text and not re.search(r"(?<![\w.])4821(?![\w])", text)
        return
    for f in forms(PLANTED[name]):
        assert f not in text and f not in json.dumps(h), (name, f)


@pytest.mark.parametrize("name", sorted(KEYS))
def test_ac25_each_key_shape_is_redacted_by_shape_alone(name):
    v = KEYS[name] if name != "azure" else f"AccountKey={KEYS[name]};"
    h, counts = redact_har(har(entry(url=f"{S}/x", rtype="Fetch", mime="application/json", body=json.dumps({"k": v}))))
    assert KEYS[name] not in json.dumps(h) and counts.get("key"), name


# ---- AC 23: typed words stay readable --------------------------------------------------------------------------
def test_ac23_laptop_flow():
    raw = har(entry("POST", f"{S}/search", post="q=laptop&color=silver", status=302,
                    resp_headers={"Location": "/results?q=laptop"}),
              entry(url=f"{S}/results?q=laptop", body='<h1>Results for laptop</h1><a href="/product/laptop-pro-14">L</a>'),
              entry(url=f"{S}/product/laptop-pro-14", body="<h1>Laptop Pro 14</h1>"))
    key = new_key()
    h, _ = redact_har(copy.deepcopy(raw), key=key)
    es = h["log"]["entries"]
    assert "laptop" not in es[0]["request"]["postData"]["text"]  # hidden in the request body ...
    assert es[0]["request"]["postData"]["text"].startswith("q=tfredacted-")
    assert "Results for laptop" in es[1]["response"]["content"]["text"]  # ... but the page still says laptop
    t = Tape(h, key=key)
    assert t.match("GET", f"{S}/product/laptop-pro-14", resource_type="Document").status == 200
    assert t.match("POST", f"{S}/search", "q=laptop&color=silver", "application/x-www-form-urlencoded", "Document")
    assert diff(t)["value_differences"] == []  # and the typed word compares by hash


# ---- AC 26: multipart -------------------------------------------------------------------------------------------
def test_ac26_multipart_parts_compared_by_hash_and_names():
    mp = ('--A1\r\nContent-Disposition: form-data; name="title"\r\n\r\nQuarterly report\r\n'
          '--A1\r\nContent-Disposition: form-data; name="doc"; filename="r.txt"\r\n\r\nbody\r\n--A1--\r\n')
    raw = har(entry("POST", f"{S}/upload", post=mp, post_mime="multipart/form-data; boundary=A1", rtype="Fetch"))
    key = new_key()
    h, _ = redact_har(copy.deepcopy(raw), key=key)
    assert "Quarterly report" not in h["log"]["entries"][0]["request"]["postData"]["text"]
    t = Tape(h, key=key)
    t.match("POST", f"{S}/upload", mp.replace("A1", "Z9").replace("Quarterly", "Annual"), "multipart/form-data; boundary=Z9",
            "Fetch")
    t.match("POST", f"{S}/upload", mp.replace("A1", "Z9").replace('name="title"', 'name="heading"'),
            "multipart/form-data; boundary=Z9", "Fetch")
    d = diff(t)
    assert d["value_differences"][0]["fields"] == ["title"]
    fd = d["field_differences"][0]
    assert fd["missing_fields"] == ["title"] and fd["extra_fields"] == ["heading"]


# ---- AC 27: path segments ----------------------------------------------------------------------------------------
def test_ac27_asset_hash_kept_reset_token_redacted_served_and_hashed():
    asset = "/static/app.3f2a9c1b7d4e8f60a1b2c3d4e5f60718.js"
    tok = "rst9f3c2a7d18b64e0a5c9d2f7b1e3a8c6"
    raw = har(entry(url=S + asset, rtype="Script", mime="application/javascript", body="x=1"),
              entry(url=f"{S}/reset/{tok}", body="<p>choose a password</p>"))
    key = new_key()
    h, _ = redact_har(copy.deepcopy(raw), key=key)
    urls = [e["request"]["url"] for e in h["log"]["entries"]]
    assert urls[0] == S + asset and tok not in json.dumps(h)
    t = Tape(h, key=key)
    assert t.match("GET", S + asset, resource_type="Script").status == 200
    assert t.match("GET", f"{S}/reset/{tok}", resource_type="Document").status == 200  # served
    assert diff(t)["value_differences"] == []
    t.match("GET", f"{S}/reset/someoneelsestoken1234", resource_type="Document")
    assert diff(t)["value_differences"][0]["fields"] == ["path[2]"]  # compared by hash


# ---- AC 29: Playwright attach ----------------------------------------------------------------------------------
def test_ac29_redact_inlines_and_redacts_playwright_attachments(tmp_path):
    secret = "rak5Qr1St7Uv3Wx9Yz4Ab8Cd2"
    (tmp_path / "abc.json").write_text(json.dumps({"accessKey": secret}))
    e = entry(url=f"{S}/api/x", rtype=None, mime="application/json")
    e["response"]["content"] = {"size": 30, "mimeType": "application/json", "_file": "abc.json"}
    (tmp_path / "pw.har").write_text(json.dumps(har(e)))
    out = tmp_path / "out"
    assert main(["redact", str(tmp_path / "pw.har"), str(out), "--key-file", str(tmp_path / "k.key")]) == 0
    for f in out.rglob("*"):
        if f.is_file():
            assert secret not in f.read_text(), f
    t = Tape.load(str(out))
    assert b"tfredacted-" in t.match("GET", f"{S}/api/x").body


# ---- AC 30: secret fields aren't hashed unless --hash-secrets --------------------------------------------------
@pytest.mark.parametrize("hash_secrets", [False, True])
def test_ac30_password_otp_pin_cvv_cvc(hash_secrets):
    body = "password=a1b2c3d4&otp=918273&pin=4821&cvv=123&cvc=456&email=a@b.test"
    raw = har(entry("POST", f"{S}/pay", post=body, rtype="Fetch"))
    h, _ = redact_har(raw, key=new_key(), hash_secrets=hash_secrets)
    hashed = set((h["log"]["entries"][0].get("_tfValues") or {}).get("body") or {})
    assert ({"password", "otp", "pin", "cvv", "cvc"} <= hashed) is hash_secrets
    assert ({"password", "otp", "pin", "cvv", "cvc"} & hashed == set()) is (not hash_secrets)
    assert "email" in hashed
