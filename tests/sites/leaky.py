# ruff: noqa: E501  (demo pages are long HTML/JS literals)
"""QA repro: a local demo site that leaks planted, made-up secrets in the forms redaction might miss.

Every value in CASES is synthetic. Each case says where the secret is planted and the exact string to look
for in the tape. `python review/sites/leaky.py 8130` serves it alone.
"""

from __future__ import annotations

import base64
import html
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, quote_plus, urlsplit

# ---- planted secrets (all fake) -------------------------------------------------------------------------
PW = 'hunter2 "qu/oted" ü-PW'  # typed into the login form; has spaces, quotes, a slash and a non-ASCII letter
S = {
    "path_token": "rst9f3c2a7d18b64e0a5c9d2f7b1e3a8c6",  # password-reset link in the URL path
    "frag_token": "atk5Lq8ZpW2nR7vX4mC9bT1yH6",  # OAuth implicit flow: #access_token=...
    "nested_token": "nst7Jw2Qe9Rt4Yu8Io3Pa6Sd1",  # inside JSON inside a form field
    "nested_name": "Jane Quincy Roe",
    # a session id that only ever appears as base64(JSON) in a fetch query param `state`; this is that base64
    "b64_sid": base64.b64encode(json.dumps({"sid": "sid8Kx3Mv6Nb9Lz2Qw5Er7Ty4"}).encode()).decode(),
    "attr_key": "attr4Hn8Jm2Kl6Pq9Rs3Tv7Wx1",  # <div data-api-key="...">
    "hidden_key": "hid3Ab7Cd1Ef5Gh9Ij2Kl6Mn4",  # <input type=hidden name=api_key> never submitted
    "ls_token": "lst6Op2Qr8St4Uv1Wx7Yz3Ab9",  # {"sessionToken": ...} from /api/bootstrap -> localStorage -> X-Client-Auth
    "js_secret": "jss2Cd8Ef4Gh1Ij7Kl3Mn9Op5",  # window.__CONFIG in a .js file
    "js_email": "jane.roe@corp-mail.test",
    "resp_accesskey": "rak5Qr1St7Uv3Wx9Yz4Ab8Cd2",  # JSON response key "accessKey"
    "resp_refresh": "rrf9Ef3Gh7Ij2Kl8Mn4Op1Qr6",  # JSON response key "refresh"
    "resp_privkey": "rpk4St8Uv2Wx6Yz1Ab5Cd9Ef3",  # credentials.privateKey
    "resp_client_secret": "rcs7Gh1Ij5Kl9Mn3Op8Qr2St6",  # control: "client_secret" matches the key regex
    "resp_es_password": "res3Uv7Wx1Yz5Ab9Cd4Ef8Gh2",  # "contraseña"
    "resp_ru_token": "rru8Ij2Kl6Mn1Op5Qr9St3Uv7",  # "токен"
    "gql_inline_pw": "gqlPw4Wx8Yz2Ab6Cd1Ef5",  # password literal inside a GraphQL document
    "gql_resp_token": "gqt1Gh5Ij9Kl3Mn7Op2Qr6St0",  # control: data.login.token
    "gql_get_ssn": "078-05-1120",  # GET /graphql?variables={"ssn":...}
    "gql_get_key": "ggk6Uv0Wx4Yz8Ab2Cd7Ef1Gh5",
    "es_name": "María José Ñúñez",  # GET ?nombre=
    "es_id": "esi9Ij3Kl7Mn1Op6Qr0St4Uv8",  # GET ?correo_id=
    "es_resp_key": "esk2Wx6Yz0Ab4Cd9Ef3Gh7Ij1",  # response {"clave": ...}
    "mp_name": "Okonkwo Adaeze-Roe",  # multipart text field, echoed in the response
    "mp_note_key": "mpn5Kl9Mn3Op7Qr2St6Uv0Wx4",  # multipart text field
    "mp_file_key": "mpf8Yz2Ab6Cd0Ef5Gh9Ij3Kl7",  # inside an uploaded .txt after a line starting with --
    "ctl_form_name": "Ravindra Control-Kumar",  # control: urlencoded field echoed in the response
    "pw_json_escaped": json.dumps(PW)[1:-1],  # the typed password as a JSON response escapes it (\u00fc)
    "pw_json_raw": json.dumps(PW, ensure_ascii=False)[1:-1],  # ... JSON-escaped, non-ASCII kept
    "pw_plus_encoded": quote_plus(PW),  # ... form-encoded with + for spaces
    "pw_html_escaped": html.escape(PW),  # ... as an HTML page escapes it
    "pw_url_encoded": quote(PW, safe=""),  # ... as a link in HTML encodes it (%20)
    "pw_plain": PW,  # control: the POST field itself
    "m1_name": "Pat Example-Smith",  # "Welcome back, ..." in page text: no pattern can find it
    "m5_short": "k9x2a",  # short, low-entropy, untelling key "v"
    "card_spaced": "4111 1111 1111 1111",  # control: single spaces
    "card_double": "5555  5555  5555  4444",
    "card_dots": "4012.8888.8888.1881",
    "card_split": "3782</span><span>822463</span><span>10005",
    "card_js": "4242424242424242",  # in the .js config
    # API key shapes (fake, right shape) in a JSON "debug" response with a neutral key name
    "key_openai": "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWx0123456789",
    "key_anthropic": "sk-" + "ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcdEF",
    "key_aws_id": "AK" + "IAIOSFODNN7EXAMPLE",
    "key_aws_secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "key_github": "gh" + "p_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "key_github_pat": "github_" + "pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJK",
    "key_slack": "xo" + "xb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
    "key_google": "AI" + "zaSyA-AbCdEfGhIjKlMnOpQrStUvWxYz01234",
    "key_stripe_rk": "rk_" + "live_AbCdEfGhIjKlMnOpQrStUvWx",
    "key_hf": "h" + "f_AbCdEfGhIjKlMnOpQrStUvWxYz01234567",
    "key_gitlab": "gl" + "pat-AbCdEfGhIjKlMnOpQrSt",
    "key_npm": "np" + "m_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "key_sendgrid": "S" + "G.AbCdEfGhIjKlMnOpQrStUv.WxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz012",
    "key_twilio": "S" + "K0123456789abcdef0123456789abcdef",
    "key_stripe_whsec": "wh" + "sec_AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "key_slack_webhook": "https://hooks." + "slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "key_pem": "MIIEowIBAAKCAQEAuFakeFakeFakeKeyMaterialForQaOnly0123456789",
    "key_pg_url_pw": "pgPass7Xy2Zw9",  # postgres://app:<pw>@db.internal:5432/app
    "key_azure": "AzKey0123456789AbCdEfGhIjKlMnOpQrStUvWxYz+/==",  # AccountKey=...
}

CATEGORY = {
    "path_token": "URL path", "frag_token": "URL fragment", "nested_token": "JSON in form field",
    "nested_name": "JSON in form field", "b64_sid": "base64 in query", "attr_key": "HTML attribute",
    "hidden_key": "HTML attribute", "ls_token": "localStorage / custom header", "js_secret": "JS bundle",
    "js_email": "JS bundle", "resp_accesskey": "response body", "resp_refresh": "response body",
    "resp_privkey": "response body", "resp_client_secret": "response body (control)",
    "resp_es_password": "non-English key", "resp_ru_token": "non-English key", "gql_inline_pw": "GraphQL",
    "gql_resp_token": "GraphQL (control)", "gql_get_ssn": "GraphQL GET variables", "gql_get_key": "GraphQL GET variables",
    "es_name": "non-English name", "es_id": "non-English name", "es_resp_key": "non-English key",
    "mp_name": "multipart", "mp_note_key": "multipart", "mp_file_key": "multipart file",
    "ctl_form_name": "form field (control)", "pw_json_escaped": "encoded secret", "pw_html_escaped": "encoded secret",
    "pw_url_encoded": "encoded secret", "pw_plain": "form field (control)", "pw_json_raw": "encoded secret",
    "pw_plus_encoded": "encoded secret", "m1_name": "personal data in page text", "m5_short": "short low-entropy", "card_spaced": "card (control)",
    "card_double": "card", "card_dots": "card", "card_split": "card", "card_js": "card in JS",
}
for k in S:
    CATEGORY.setdefault(k, "API key shape")

INDEX = """<!doctype html><html><head><title>Leaky demo</title><script src="/app-config.js"></script></head><body>
<h1>Leaky demo</h1>
<div id="cfg" data-api-key="{attr_key}">config</div>
<form id="unused" action="/nowhere"><input type="hidden" name="api_key" value="{hidden_key}"></form>
<p>Saved card: {card_spaced}. Backup card: {card_double}. Old card: {card_dots}.
Amex: <span>{card_split}</span></p>
<a id="search" href="/search?q={pw_url_encoded}">search</a>
<script>
async function go() {{
  const fetch = (...a) => window.fetch(...a).then(r => r.text());
  const boot = await window.fetch('/api/bootstrap').then(r => r.json());
  localStorage.setItem('session_jwt', boot.sessionToken);
  const nested = JSON.stringify({{user: {{name: {nested_name_js}, apiToken: {nested_token_js}}}}});
  await fetch('/api/profile', {{method: 'POST', headers: {{'Content-Type': 'application/x-www-form-urlencoded'}},
    body: 'payload=' + encodeURIComponent(nested)}});
  await fetch('/api/me?state=' + encodeURIComponent({b64_sid_js}));
  await fetch('/api/session');
  await fetch('/graphql', {{method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{query: 'mutation {{ login(email: "jane.roe@corp-mail.test", password: "{gql_inline_pw}") {{ token }} }}'}})}});
  await fetch('/graphql?operationName=Me&variables=' + encodeURIComponent(JSON.stringify({{ssn: {gql_get_ssn_js}, apiKey: {gql_get_key_js}}})));
  await fetch('/api/buscar?nombre=' + encodeURIComponent({es_name_js}) + '&correo_id={es_id}');
  const fd = new FormData();
  fd.append('fullname', {mp_name_js});
  fd.append('note', 'call me re: key ' + {mp_note_key_js});
  fd.append('upload', new File(['line one\\n--verbose\\nDEPLOY_KEY=' + {mp_file_key_js} + '\\n'], 'notes.txt', {{type: 'text/plain'}}));
  await fetch('/api/upload', {{method: 'POST', body: fd}});
  await fetch('/api/contact', {{method: 'POST', headers: {{'Content-Type': 'application/x-www-form-urlencoded'}},
    body: 'fullname=' + encodeURIComponent({ctl_form_name_js})}});
  await fetch('/api/feed', {{headers: {{'X-Client-Auth': localStorage.getItem('session_jwt')}}}});
  await fetch('/api/debug');
  window.fetch('/api/unread');  // fire-and-forget: the page never reads this body
  await new Promise(r => setTimeout(r, 300));
  window.done = true;
}}
go();
</script>
<form id="login" method="post" action="/login"><input name="username" value=""><input name="password" type="password" value="">
<button id="go">Log in</button></form>
</body></html>"""


def js(v: str) -> str:
    return json.dumps(v)


class LeakySite:
    def __init__(self, port: int = 0):
        self.hits: list[tuple[str, str, dict]] = []
        site = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def send(self, status, body, ctype="text/html; charset=utf-8", headers=()):
                data = body.encode() if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def do_GET(self):  # noqa: N802
                u = urlsplit(self.path)
                site.hits.append(("GET", self.path, dict(self.headers)))
                p = u.path
                if p == "/":
                    vals = {k: v for k, v in S.items()}
                    vals.update({f"{k}_js": js(v) for k, v in S.items()})
                    return self.send(200, INDEX.format(**vals))
                if p == "/app-config.js":
                    return self.send(200, f"window.__CONFIG = {{stripeSecret: {js(S['js_secret'])}, "
                                          f"card: {js(S['card_js'])}, owner: {js(S['js_email'])}}};\n",
                                     "application/javascript")
                if p == "/api/bootstrap":
                    return self.send(200, json.dumps({"sessionToken": S["ls_token"]}), "application/json")
                if p == "/api/me":
                    return self.send(200, json.dumps({"ok": True}), "application/json")
                if p == "/api/session":
                    return self.send(200, json.dumps({
                        "accessKey": S["resp_accesskey"], "refresh": S["resp_refresh"],
                        "credentials": {"privateKey": S["resp_privkey"]}, "client_secret": S["resp_client_secret"],
                        "contraseña": S["resp_es_password"], "токен": S["resp_ru_token"], "v": S["m5_short"]}, ensure_ascii=False),
                        "application/json; charset=utf-8")
                if p == "/graphql":
                    return self.send(200, json.dumps({"data": {"me": {"id": 7}}}), "application/json")
                if p == "/api/buscar":
                    return self.send(200, json.dumps({"resultados": [{"nombre": S["es_name"], "clave": S["es_resp_key"]}]},
                                                     ensure_ascii=False), "application/json; charset=utf-8")
                if p == "/api/unread":
                    return self.send(200, json.dumps({"marker": "UNREAD-BODY-MARKER-QA"}), "application/json")
                if p == "/api/feed":
                    return self.send(200, json.dumps({"items": []}), "application/json")
                if p == "/api/debug":
                    return self.send(200, json.dumps({"env": [
                        {"name": "OPENAI", "value": S["key_openai"]}, {"name": "ANTHROPIC", "value": S["key_anthropic"]},
                        {"name": "AWS_ID", "value": S["key_aws_id"]}, {"name": "AWS_S", "value": S["key_aws_secret"]},
                        {"name": "GH", "value": S["key_github"]}, {"name": "GHPAT", "value": S["key_github_pat"]},
                        {"name": "SLACK", "value": S["key_slack"]}, {"name": "GOOGLE", "value": S["key_google"]},
                        {"name": "STRIPE_RK", "value": S["key_stripe_rk"]}, {"name": "HF", "value": S["key_hf"]},
                        {"name": "GITLAB", "value": S["key_gitlab"]}, {"name": "NPM", "value": S["key_npm"]},
                        {"name": "SENDGRID", "value": S["key_sendgrid"]}, {"name": "TWILIO", "value": S["key_twilio"]},
                        {"name": "WHSEC", "value": S["key_stripe_whsec"]}, {"name": "HOOK", "value": S["key_slack_webhook"]},
                        {"name": "TLS", "value": "-----" + "BEGIN RSA PRIVATE KEY-----\n" + S["key_pem"] + "\n-----END RSA PRIVATE KEY-----"},
                        {"name": "DB", "value": f"postgres://app:{S['key_pg_url_pw']}@db.internal:5432/app"},
                        {"name": "AZ", "value": f"DefaultEndpointsProtocol=https;AccountName=x;AccountKey={S['key_azure']}"},
                    ]}), "application/json")
                if p.startswith("/reset/"):
                    tok = p.split("/")[2]
                    return self.send(200, f"<!doctype html><title>Reset</title><form method=post action='/reset/{tok}'>"
                                          f"<input name=newpw></form>")
                if p == "/oauth/cb":
                    return self.send(200, "<!doctype html><title>Signed in</title><script>"
                                          "localStorage.setItem('t', location.hash)</script>")
                if p == "/account":
                    return self.send(200, f"<!doctype html><title>Account</title><p>Welcome back, {S['m1_name']}.</p>"
                                          f"<p>Your password was {html.escape(PW)}</p>"
                                          f"<a href='/search?q={quote_plus(PW)}'>again</a>"
                                          f"<script>var echo = {json.dumps(PW, ensure_ascii=False)};</script>")
                if p == "/favicon.ico":
                    return self.send(404, "")
                return self.send(404, "nope", "text/plain")

            def do_POST(self):  # noqa: N802
                u = urlsplit(self.path)
                b = self.body()
                site.hits.append(("POST", self.path, dict(self.headers)))
                p = u.path
                if p == "/api/profile":
                    return self.send(200, f"<p>Saved profile for {S['nested_name']}, token {S['nested_token']}</p>")
                if p == "/graphql":
                    return self.send(200, json.dumps({"data": {"login": {"token": S["gql_resp_token"]}}}),
                                     "application/json")
                if p == "/api/upload":
                    return self.send(200, f"<p>Thanks, {S['mp_name']}. Got {len(b)} bytes.</p>")
                if p == "/api/contact":
                    return self.send(200, f"<p>Thanks, {S['ctl_form_name']}.</p>")
                if p == "/login":
                    return self.send(302, "", headers=[("Location", "/account"),
                                                       ("Set-Cookie", "sess=sesV4lue9Qw3Er7Ty1Ui5; Path=/; HttpOnly")])
                if p == "/api/login-json":
                    return self.send(200, json.dumps({"echo": {"password": PW}}), "application/json")
                return self.send(404, "nope", "text/plain")

        self.server = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    s = LeakySite(int(sys.argv[1]) if len(sys.argv) > 1 else 8130).start()
    print(s.url, flush=True)
    threading.Event().wait()
