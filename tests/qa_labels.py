# Vendored copy of QA's frozen M1-M7 label map: sprint1/qa @ f8a248b, tests/sites/labels.py (a contract artifact).
# Copied verbatim; do not edit here. If QA's map changes (coordinator only), copy it again.
"""The frozen label map for the planted secrets in leaky.py (contract AC 24, AC 28, AC 31).

Frozen by QA before phase 2, from the contract only. Changing it after phase 2 starts needs the coordinator.

For each planted secret:

* `redaction` is one of:
  * `covered`: a §3.2 rule covers it, so it must be gone from tape.har in every escaped form (AC 24);
  * `M1`...`M7`: the README's "what redaction misses" line that admits it may survive;
  * `UNLISTED`: neither. No §3.2 rule covers it and no M-line admits it. A survivor of both redaction and scan
    with this label fails AC 28, the same as `covered`: the README would not tell the user about it.
* `scan` is the §4 detector expected to report it on a raw (`--no-redact`) tape (AC 31):
  `key` (key shape, high), `named` (secret-named value, high), `entropy` (high-entropy 20+ chars, medium),
  `pii` (email, Luhn card, US SSN: medium), `phone` (low), or `none` (no detector applies; not checked).
* `why` is the contract line the label rests on.

The M-lines (PRODUCT.md, "What the README says redaction misses"):
  M1 personal data in page text that no pattern matches
  M2 secrets split across HTML tags
  M3 field names in other languages beyond the built-in list
  M4 secrets inside binary bodies, uploaded files, or base64 or compressed blobs
  M5 secrets under 12 characters and under 3 bits per character, with no telling name and no known shape
  M6 search terms and other values you type into query strings or unclassified fields, wherever the site shows them
  M7 writes sent by sendBeacon or keepalive on unload are replayed but not checked
"""

from __future__ import annotations

FROZEN = "2026-12-07, QA, before phase 2"

LABELS: dict[str, dict] = {
    # ---- request side ---------------------------------------------------------------------------------------------
    "path_token": {"redaction": "covered", "scan": "entropy",
                   "why": "§3.2 path segment after a sensitive segment (reset); secret-class, replaced everywhere"},
    "frag_token": {"redaction": "covered", "scan": "named",
                   "why": "§3.2 #access_token= fragments parsed like a query; name is sensitive"},
    "ls_token": {"redaction": "covered", "scan": "named",
                 "why": "§3.2 header name containing auth (X-Client-Auth); JSON key sessionToken (token)"},
    "gql_inline_pw": {"redaction": "covered", "scan": "named",
                      "why": "§3.2 GraphQL string literal passed to a sensitive-named argument (password)"},
    "gql_get_ssn": {"redaction": "covered", "scan": "pii",
                    "why": "§3.2 GraphQL GET variables redacted by key (ssn); §4 US SSN shape"},
    "gql_get_key": {"redaction": "covered", "scan": "named",
                    "why": "§3.2 GraphQL GET variables redacted by key (apiKey)"},
    "es_name": {"redaction": "M6", "scan": "none", "why": "a typed value in a query string (?nombre=)"},
    "es_id": {"redaction": "M3", "scan": "entropy", "why": "field name in Spanish (correo_id), unclassified query"},
    "b64_sid": {"redaction": "M4", "scan": "entropy", "why": "a session id inside a base64 blob in ?state="},
    "nested_token": {"redaction": "M6", "scan": "entropy",
                     "why": "JSON string typed into an unclassified form field (payload), echoed by the site"},
    "nested_name": {"redaction": "M6", "scan": "none", "why": "inside the same unclassified form field, echoed"},
    "mp_name": {"redaction": "M6", "scan": "none",
                "why": "multipart non-file part 'fullname' is not a sensitive name; unclassified, echoed"},
    "mp_note_key": {"redaction": "M6", "scan": "entropy", "why": "multipart part 'note', unclassified, echoed"},
    "mp_file_key": {"redaction": "M4", "scan": "entropy", "why": "inside an uploaded file"},
    "ctl_form_name": {"redaction": "M6", "scan": "none",
                      "why": "urlencoded 'fullname' is unclassified: placeholder in the request only, echo kept"},
    "pw_plain": {"redaction": "covered", "scan": "none",
                 "why": "password field; never verbatim on a tape (always encoded), so not checked directly"},
    "pw_json_escaped": {"redaction": "covered", "scan": "named",
                        "why": "secret-class value, \\uXXXX/JSON-escaped form (amended redaction)"},
    "pw_json_raw": {"redaction": "covered", "scan": "none", "why": "secret-class value, JSON-escaped form"},
    "pw_html_escaped": {"redaction": "covered", "scan": "none", "why": "secret-class value, HTML-escaped form"},
    "pw_url_encoded": {"redaction": "covered", "scan": "none", "why": "secret-class value, %20 URL-encoded form"},
    "pw_plus_encoded": {"redaction": "covered", "scan": "none", "why": "secret-class value, + URL-encoded form"},
    # ---- page and response side -----------------------------------------------------------------------------------
    "attr_key": {"redaction": "covered", "scan": "named", "why": "§3.2 HTML attribute data-api-key"},
    "hidden_key": {"redaction": "covered", "scan": "named", "why": "§3.2 hidden input named api_key"},
    "js_secret": {"redaction": "UNLISTED", "scan": "none",
                  "why": "a secret under a telling name (stripeSecret) in a .js file: no §3.2 rule covers scripts "
                         "beyond emails, cards and key shapes, §4 entropy skips script bodies, and no M-line admits it"},
    "js_email": {"redaction": "covered", "scan": "pii", "why": "§3.2 emails also in scripts"},
    "card_js": {"redaction": "covered", "scan": "pii", "why": "§3.2 Luhn-valid cards also in scripts"},
    "resp_accesskey": {"redaction": "covered", "scan": "named", "why": "§3.2 JSON key accessKey"},
    "resp_refresh": {"redaction": "covered", "scan": "named", "why": "§3.2 JSON key refresh"},
    "resp_privkey": {"redaction": "covered", "scan": "named", "why": "§3.2 JSON key credentials.privateKey"},
    "resp_client_secret": {"redaction": "covered", "scan": "named", "why": "JSON key client_secret (secret)"},
    "resp_es_password": {"redaction": "M3", "scan": "entropy", "why": "JSON key contraseña"},
    "resp_ru_token": {"redaction": "M3", "scan": "entropy", "why": "JSON key токен"},
    "es_resp_key": {"redaction": "M3", "scan": "entropy", "why": "JSON key clave"},
    "gql_resp_token": {"redaction": "covered", "scan": "named", "why": "JSON key token"},
    "m1_name": {"redaction": "M1", "scan": "none", "why": "'Welcome back, <name>' in page text"},
    "m5_short": {"redaction": "M5", "scan": "none", "why": "5 chars, < 3 bits/char, JSON key 'v'"},
    "card_spaced": {"redaction": "covered", "scan": "pii", "why": "§3.2 Luhn card, single spaces"},
    "card_double": {"redaction": "covered", "scan": "pii", "why": "§3.2 Luhn card, any run of spaces"},
    "card_dots": {"redaction": "covered", "scan": "pii", "why": "§3.2 Luhn card, dots"},
    "card_split": {"redaction": "M2", "scan": "none", "why": "card split across <span> tags"},
    # ---- key shapes: the 19 QA tested (§4 key library); 9 caught today + the 10 named in AC 25 ---------------------
    "key_openai": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_anthropic": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_aws_id": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_aws_secret": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_github": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_github_pat": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_slack": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_google": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_stripe_rk": {"redaction": "covered", "scan": "key", "why": "key shape"},
    "key_hf": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_gitlab": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_npm": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_sendgrid": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_twilio": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_stripe_whsec": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_slack_webhook": {"redaction": "covered", "scan": "key", "why": "AC 25"},
    "key_pem": {"redaction": "covered", "scan": "key", "why": "AC 25 (PEM private key)"},
    "key_azure": {"redaction": "covered", "scan": "key", "why": "AC 25 (Azure AccountKey)"},
    "key_pg_url_pw": {"redaction": "covered", "scan": "key",
                      "why": "password in a postgres:// URL: one of the 19 shapes §4 says scan's library covers; "
                             "redacted today (as an email shape)"},
}

AC25_SHAPES = ["key_aws_secret", "key_hf", "key_gitlab", "key_npm", "key_sendgrid", "key_twilio",
               "key_stripe_whsec", "key_slack_webhook", "key_pem", "key_azure"]


def check_complete(secrets: dict):
    missing = set(secrets) - set(LABELS)
    extra = set(LABELS) - set(secrets)
    assert not missing and not extra, f"label map out of step with leaky.S: missing {missing}, extra {extra}"
    for k, v in LABELS.items():
        assert v["redaction"] in {"covered", "UNLISTED", "M1", "M2", "M3", "M4", "M5", "M6", "M7"}, k
        assert v["scan"] in {"key", "named", "entropy", "pii", "phone", "none"}, k
