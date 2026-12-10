import base64
import json

from helpers import entry, har

from trumanflow.redact import luhn_ok, redact_har, sensitive_name
from trumanflow.scan import scan_har

CSRF = "Zq9xLk2PwR7mN4vB8cT1yH6s"
SESSION = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
JWT = "ey" "JhbGciOiJIUzI1NiJ9.ey" "JzdWIiOiJ0ZXN0LXVzZXIifQ.c2lnbmF0dXJlLXZhbHVlLWhlcmU"


def login_har():
    return har(
        entry(url="https://shop.example.test/login",
              body=f'<form><input type="hidden" name="csrf_token" value="{CSRF}"></form>'),
        entry("POST", "https://shop.example.test/login", status=302,
              post=f"csrf_token={CSRF}&username=jane.doe&password=hunter2-secret",
              resp_headers={"Location": "/account", "Set-Cookie": f"sess={SESSION}; Path=/; HttpOnly; Secure"}),
        entry(url="https://shop.example.test/account", req_headers={"Cookie": f"sess={SESSION}; theme=dark"},
              body="<p>Welcome back, jane.doe@realmail.test. Call +1 415-555-0134. Card 4111 1111 1111 1111.</p>"),
        entry(url="https://api.example.test/me", rtype="Fetch", mime="application/json",
              req_headers={"Authorization": f"Bearer {JWT}"},
              body=json.dumps({"name": "Jane", "access_token": "tok_live_8f7e6d5c4b3a2918", "plan": "pro"})),
        entry("POST", "https://api.example.test/cart", rtype="Fetch", mime="application/json",
              post=json.dumps({"sku": "SKU-1", "qty": 2, "note": "leave at door", "page": 3}),
              post_mime="application/json", body='{"ok":true}'),
        entry(url="https://shop.example.test/app.js", rtype="Script", mime="application/javascript",
              body='var supportEmail="help@company.test"; var build="2026"; var k="' + CSRF + '";'),
    )


def dump(h):
    return json.dumps(h)


def test_secrets_are_gone():
    h, counts = redact_har(login_har())
    text = dump(h)
    for secret in (CSRF, SESSION, JWT, "hunter2-secret", "jane.doe", "tok_live_8f7e6d5c4b3a2918",
                   "jane.doe@realmail.test", "415-555-0134", "4111 1111 1111 1111", "leave at door", "SKU-1"):
        assert secret not in text, secret
    # the cart's unclassified values ("leave at door", "SKU-1") are placeholders in that request body only
    assert counts["cookie"] >= 1 and counts["field"] >= 2 and counts["email"] >= 1


def test_placeholders_are_consistent():
    h, _ = redact_har(login_har())
    es = h["log"]["entries"]
    html_token = es[0]["response"]["content"]["text"].split('value="')[1].split('"')[0]
    posted = dict(x.split("=") for x in es[1]["request"]["postData"]["text"].split("&"))
    assert html_token == posted["csrf_token"]
    set_cookie = next(x["value"] for x in es[1]["response"]["headers"] if x["name"] == "Set-Cookie")
    cookie = next(x["value"] for x in es[2]["request"]["headers"] if x["name"] == "Cookie")
    assert set_cookie.split(";")[0].split("=")[1] == cookie.split(";")[0].split("=")[1]
    assert "Path=/; HttpOnly; Secure" in set_cookie  # attributes kept
    assert "theme=tfredacted-cookie-" in cookie  # every cookie value goes; names stay


def test_structure_kept():
    h, _ = redact_har(login_har())
    es = h["log"]["entries"]
    cart = json.loads(es[4]["request"]["postData"]["text"])
    assert cart["qty"] == 2 and cart["page"] == 3  # small numbers and allow-listed fields are not user data
    assert set(cart) == {"sku", "qty", "note", "page"}
    me = json.loads(es[3]["response"]["content"]["text"])
    assert me["plan"] == "pro"
    assert es[3]["request"]["headers"][0]["value"].startswith("Bearer tfredacted-")


def test_scripts_lose_secrets_emails_and_cards_but_keep_code():
    h, _ = redact_har(login_har())
    js = h["log"]["entries"][5]["response"]["content"]["text"]
    assert "help@company.test" not in js and 'var supportEmail="tfredacted-email-' in js  # emails go (contract §3.2)
    assert CSRF not in js  # a known token is removed
    assert 'var build="2026"' in js  # code is left alone


def test_keep_field():
    h, _ = redact_har(login_har(), keep_fields=("username",))
    assert "username=jane.doe" in h["log"]["entries"][1]["request"]["postData"]["text"]


def test_base64_body_scrubbed():
    body = base64.b64encode(b"<p>mail me: someone@realmail.test</p>").decode()
    h, _ = redact_har(har(entry(body=body, encoding="base64")))
    assert b"someone@realmail.test" not in base64.b64decode(h["log"]["entries"][0]["response"]["content"]["text"])


def test_scan_finds_then_clears():
    raw = login_har()
    kinds = {f["kind"] for f in scan_har(raw)}
    assert {"cookie", "secret-named", "email", "card-number"} <= kinds
    assert "jwt" in {f["kind"] for f in scan_har(har(entry(body=f"token={JWT}")))}
    h, _ = redact_har(raw)
    assert scan_har(h, min_severity="medium") == []


def test_scan_never_prints_values():
    findings = scan_har(login_har())
    assert SESSION not in json.dumps(findings) and CSRF not in json.dumps(findings)


def test_luhn_and_timestamps():
    assert luhn_ok("4111111111111111")
    assert not luhn_ok("4111111111111112")
    assert not luhn_ok("1796136768539")  # a 13-digit millisecond timestamp is not a card


def test_sensitive_names():
    for n in ("password", "lastName", "user_email", "csrfmiddlewaretoken", "X-Api-Key", "pin"):
        assert sensitive_name(n), n
    for n in ("company", "page", "hotel", "sort", "expand"):
        assert not sensitive_name(n), n


def test_hosts_are_never_secrets():
    h = har(entry(url="https://quotes.example.test/page/2/",
                  req_headers={":authority": "quotes.example.test", "referer": "https://quotes.example.test/"}))
    h, counts = redact_har(h)
    e = h["log"]["entries"][0]
    assert e["request"]["url"] == "https://quotes.example.test/page/2/"
    assert e["request"]["headers"][0]["value"] == "quotes.example.test"
    assert counts == {}


def multipart(boundary, fields, files=()):
    out = []
    for name, value in fields:
        out.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n')
    for name, filename, value in files:
        out.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                   f'Content-Type: text/plain\r\n\r\n{value}\r\n')
    return "".join(out) + f"--{boundary}--\r\n"


def test_multipart_fields_are_redacted_one_by_one():
    b = "----WebKitFormBoundaryAbC123xyz"
    body = multipart(b, [("full_name", "Zora Quillfeather"), ("note", "ring the side bell twice")],
                     [("upload", "medical-notes.txt", "patient id MRN-4471-QX")])
    h = har(entry("POST", "https://shop.example.test/profile", post=body, post_mime=f"multipart/form-data; boundary={b}",
                  rtype="Fetch", mime="text/html",
                  body="<p>Saved for Zora Quillfeather: ring the side bell twice</p>"))
    out, counts = redact_har(h)
    text = dump(out)
    post = out["log"]["entries"][0]["request"]["postData"]["text"]
    # a personal name ("full_name", A1.7) and an unclassified part: hidden in the request body ...
    assert "Zora Quillfeather" not in post and "ring the side bell twice" not in post
    assert "Saved for Zora Quillfeather: ring the side bell twice" in text  # ... but their echo stays (M6, M8)
    assert "MRN-4471-QX" in post  # file contents are kept as recorded (M4)
    assert post.count(f"--{b}") == 4 and 'name="full_name"' in post  # still a multipart body, field by field


def test_multipart_parsed_without_a_mime_type():
    from trumanflow.tape import body_fields
    b = "XyZ987"
    body = multipart(b, [("a", "x=1&y=2"), ("b", "two")])
    assert body_fields(body, "") == {"a": "x=1&y=2", "b": "two"}


def test_keep_field_value_is_kept_everywhere_even_where_a_response_detector_sees_it():
    h, counts = redact_har(login_har(), keep_fields=("csrf_token",))
    assert "attribute" not in counts  # the kept token isn't counted as redacted
    es = h["log"]["entries"]
    assert CSRF in es[0]["response"]["content"]["text"] and CSRF in es[1]["request"]["postData"]["text"]
