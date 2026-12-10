"""AC 28 (and AC 24 under QA's labels): every planted secret that survives both redaction and `scan` maps to one of
M1-M7 in QA's frozen label map; a survivor labelled `covered` or `UNLISTED` fails.

Each secret in the map is planted where its label says it lives, with values made up here (QA's own planted site
isn't read). The tape is recorded raw, redacted, then scanned at the default severity.
"""

import base64
import html
import json
from urllib.parse import quote, quote_plus

import pytest
from helpers import entry, har
from qa_labels import LABELS

from trumanflow.redact import redact_har
from trumanflow.scan import Scanner
from trumanflow.values import new_key

S = "https://leaky.example.test"
PW = 'hunter2"qu/oted"ü-PW'
V = {
    "path_token": "rst4c9e1a7d38b52f0e6a1c9d4f7b2e8a3c5",
    "frag_token": "atk7Mq2XpW9nR4vB6cT1yH8z",
    "ls_token": "lst3Pq9Rs5Tu1Vw7Xy2Za8Bc4",
    "gql_inline_pw": "gqlPw7Kd2Lm9Np4Qr6",
    "gql_get_ssn": "219-09-9999",
    "gql_get_key": "ggk2Hd8Jf4Kl0Mn6Pq3Rs9Tu",
    "es_name": "Ana Lucía Peña",
    "es_id": "esi4Jk8Lm2No6Pq0Rs3Tu7Vw1",
    "b64_sid": "sid5Fg9Hj3Kl7Mn1Pq4Rs8Tu2",
    "nested_token": "nst2Df6Gh0Jk4Lm8Np3Qr7St",
    "nested_name": "Imogen Quarrie-Vale",
    "mp_name": "Tobenna Ezeh-Moore",
    "mp_note_key": "mpn8Wx2Yz6Ab0Cd4Ef9Gh3Ij",
    "mp_file_key": "mpf1Kl5Mn9Op3Qr7St2Uv6Wx",
    "ctl_form_name": "Saoirse Control-Byrne",
    "pw_plain": PW,
    "pw_json_escaped": json.dumps(PW, ensure_ascii=True)[1:-1],
    "pw_json_raw": json.dumps(PW, ensure_ascii=False)[1:-1],
    "pw_html_escaped": html.escape(PW),
    "pw_url_encoded": quote(PW, safe=""),
    "pw_plus_encoded": quote_plus(PW),
    "attr_key": "atr6Bn2Cm8Dl4Ek0Fj5Gi1Hh",
    "hidden_key": "hdn9Ab3Cd7Ef1Gh5Ij0Kl4Mn",
    "js_secret": "jss5Tu9Vw3Xy7Za1Bc6De0Fg",
    "js_email": "lena.okafor@corp-mail.test",
    "card_js": "4242424242424242",
    "resp_accesskey": "rak8Lm2No6Pq0Rs4Tu9Vw3Xy",
    "resp_refresh": "rrf1Za5Bc9De3Fg7Hi2Jk6Lm",
    "resp_privkey": "rpk7Np1Qr5St9Uv3Wx8Yz2Ab",
    "resp_client_secret": "rcs4Cd8Ef2Gh6Ij0Kl5Mn9Op",
    "resp_es_password": "res0Qr4St8Uv2Wx6Yz1Ab5Cd",
    "resp_ru_token": "rru9Ef3Gh7Ij1Kl5Mn0Op4Qr",
    "es_resp_key": "esk6St0Uv4Wx8Yz2Ab7Cd1Ef",
    "gql_resp_token": "gqt3Gh7Ij1Kl5Mn9Op4Qr8St",
    "m1_name": "Bartholomew Quince",
    "m5_short": "aaaab",
    "card_spaced": "4111 1111 1111 1111",
    "card_double": "5555  5555  5555  4444",
    "card_dots": "4012.8888.8888.1881",
    "card_split": "3782</span><span>822463</span><span>10005",
    "key_openai": "sk-" "proj-Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz",
    "key_anthropic": "sk-" "ant-api03-Zx8Cv6Bn4Nm2Lk0Jh9Gf7Ds5Ap3Oi1Uy-_qwerTY",
    "key_aws_id": "AK" "IAQWERTYUIOP123456",
    "key_aws_secret": "zXcVbNm1/Qw2Er3Ty4Ui5/" "Op6As7Df8Gh9Jk0LzX",
    "key_github": "gh" "p_Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0Xc1Vb2",
    "key_github_pat": "github" "_pat_11QWERTYU0123456789_qwertyuiopasdfghjklzxcvbnm0123456789QWERTYUIOP",
    "key_slack": "xo" "xb-210987654321-9876543210987-QwErTyUiOpAsDfGhJkLzXcVb",
    "key_google": "AI" "zaSyQ-Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0X",
    "key_stripe_rk": "rk_" "live_Qw3Er5Ty7Ui9Op1As2Df4Gh6",
    "key_hf": "h" "f_Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0Xc1",
    "key_gitlab": "gl" "pat-Qw3Er5Ty7Ui9Op1As2Df",
    "key_npm": "np" "m_Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0Xc1Vb2",
    "key_sendgrid": "S" "G.Qw3Er5Ty7Ui9Op1As2Df4.Gh6Jk8Lz0Xc1Vb2Nm3Qw4Er5Ty6Ui7Op8As9Df0Gh1Jk2Lz3",
    "key_twilio": "S" "Kfedcba9876543210fedcba9876543210",
    "key_stripe_whsec": "wh" "sec_Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0",
    "key_slack_webhook": "https://hooks." "slack.com/services/T11111111/B22222222/QwErTyUiOpAsDfGhJkLzXcVb",
    "key_pem": "MI" "IEpAIBAAKCAQEAqWeRtYuIoPaSdFgHjKlZxCvBnMqWeRtYuIoPaSdFgHjKl0123",
    "key_azure": "AzQw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0Xc1Vb2Nm+/==",
    "key_pg_url_pw": "pgQw3Er5Ty7",
}

# Values not planted verbatim on purpose: the password is only ever sent form-encoded, and its other forms are
# the escaped echoes (each its own label).
NOT_VERBATIM = {"pw_plain"}


def planted() -> dict:
    v = V
    page = (f'<p>Welcome back, {v["m1_name"]}</p>'
            f'<div id="cfg" data-api-key="{v["attr_key"]}">cfg</div>'
            f'<form action="/nowhere"><input type="hidden" name="api_key" value="{v["hidden_key"]}"></form>'
            f'<p>Saved card {v["card_spaced"]}. Backup {v["card_double"]}. Old {v["card_dots"]}. '
            f'Amex <span>{v["card_split"]}</span></p>'
            f'<p>You typed: {v["pw_html_escaped"]}</p>'
            f'<a href="/search?q={v["pw_url_encoded"]}">a</a> <a href="/s?q={v["pw_plus_encoded"]}">b</a>'
            f"<script>localStorage.setItem('sessionToken', '{v['ls_token']}');</script>")
    js = f'window.__CONFIG = {{stripeSecret: "{v["js_secret"]}", support: "{v["js_email"]}", testCard: "{v["card_js"]}"}};'
    debug = {f"k{i}": v[k] for i, k in enumerate(n for n in V if n.startswith("key_") and n != "key_pg_url_pw")}
    debug["k_azure"] = f"DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={v['key_azure']};"
    debug["db"] = f"postgres://app:{v['key_pg_url_pw']}@db.internal:5432/app"
    api = json.dumps({"accessKey": v["resp_accesskey"], "refresh": v["resp_refresh"],
                      "credentials": {"privateKey": v["resp_privkey"]}, "client_secret": v["resp_client_secret"],
                      "contraseña": v["resp_es_password"], "токен": v["resp_ru_token"], "clave": v["es_resp_key"],
                      "v": v["m5_short"], "echo_ascii": PW, "debug": debug}, ensure_ascii=True)
    api_raw = json.dumps({"echo": PW}, ensure_ascii=False)
    gql_post = json.dumps({"query": 'mutation { login(email: "x@corp-mail.test", password: "' + v["gql_inline_pw"]
                                    + '") { token } }'})
    gql_resp = json.dumps({"data": {"login": {"token": v["gql_resp_token"]}}})
    variables = quote(json.dumps({"ssn": v["gql_get_ssn"], "apiKey": v["gql_get_key"]}))
    state = quote(base64.b64encode(json.dumps({"sid": v["b64_sid"]}).encode()).decode())
    nested = quote_plus(json.dumps({"user": {"name": v["nested_name"], "apiToken": v["nested_token"]}}))
    mp = ('--QQ\r\nContent-Disposition: form-data; name="fullname"\r\n\r\n' + v["mp_name"] +
          '\r\n--QQ\r\nContent-Disposition: form-data; name="note"\r\n\r\ncall me re: key ' + v["mp_note_key"] +
          '\r\n--QQ\r\nContent-Disposition: form-data; name="upload"; filename="notes.txt"\r\n'
          'Content-Type: text/plain\r\n\r\nline one\n--verbose\nDEPLOY_KEY=' + v["mp_file_key"] + '\n\r\n--QQ--\r\n')
    echo = (f'<p>Thanks {v["nested_name"]} ({v["nested_token"]}), {v["mp_name"]}: {v["mp_note_key"]}; '
            f'{v["ctl_form_name"]}</p>')
    return har(
        entry("POST", f"{S}/login", post=f"username=demo&password={quote_plus(PW)}", status=302),
        entry(url=f"{S}/account", body=page),
        entry(url=f"{S}/app-config.js", rtype="Script", mime="application/javascript", body=js),
        entry(url=f"{S}/reset/{v['path_token']}", body="<p>choose a new password</p>"),
        entry(url=f"{S}/cb#access_token={v['frag_token']}&token_type=bearer", body="<p>ok</p>"),
        entry(url=f"{S}/api/session", rtype="Fetch", mime="application/json", body=api,
              req_headers={"X-Client-Auth": v["ls_token"]}),
        entry(url=f"{S}/api/echo", rtype="Fetch", mime="application/json", body=api_raw),
        entry("POST", f"{S}/graphql", post=gql_post, post_mime="application/json", rtype="Fetch",
              mime="application/json", body=gql_resp),
        entry(url=f"{S}/graphql?operationName=Me&variables={variables}", rtype="Fetch", mime="application/json",
              body="{}"),
        entry(url=f"{S}/api/buscar?nombre={quote(v['es_name'])}&correo_id={v['es_id']}", rtype="Fetch",
              mime="application/json", body=json.dumps({"hola": v["es_name"]}, ensure_ascii=False)),
        entry(url=f"{S}/api/me?state={state}", rtype="Fetch", mime="application/json", body="{}"),
        entry("POST", f"{S}/api/profile", post=f"payload={nested}", rtype="Fetch", body=echo),
        entry("POST", f"{S}/api/upload", post=mp, post_mime="multipart/form-data; boundary=QQ", rtype="Fetch", body=echo),
        entry("POST", f"{S}/api/contact", post=f"fullname={quote_plus(v['ctl_form_name'])}", rtype="Fetch", body=echo),
    )


def test_label_map_matches_this_planted_set():
    assert set(V) == set(LABELS)


def _redact_and_scan():
    h, _ = redact_har(planted(), key=new_key())
    seen: list[str] = []
    s = Scanner()
    orig = s.add

    def add(sev, kind, where, value):
        if sev != "low":  # what `scan` shows by default (medium and up)
            seen.append(value)
        orig(sev, kind, where, value)
    s.add = add
    for e in h["log"]["entries"]:
        s.entry(e)
    return json.dumps(h, ensure_ascii=False), seen


TAPE, SCANNED = _redact_and_scan()


def _survives_redaction(name: str) -> bool:
    return name not in NOT_VERBATIM and V[name] in TAPE


def _caught_by_scan(name: str) -> bool:
    return any(V[name] in found or found in V[name] for found in SCANNED)


@pytest.mark.parametrize("name", sorted(LABELS))
def test_ac28_every_survivor_maps_to_an_m_line(name):
    if _survives_redaction(name) and not _caught_by_scan(name):
        assert LABELS[name]["redaction"] in {"M1", "M2", "M3", "M4", "M5", "M6", "M7"}, (
            f"{name} survives redaction and scan but is labelled {LABELS[name]['redaction']}")


@pytest.mark.parametrize("name", sorted(k for k, v in LABELS.items() if v["redaction"] == "covered"))
def test_ac24_covered_labels_are_gone(name):
    if name in NOT_VERBATIM:
        return
    assert V[name] not in TAPE, name
