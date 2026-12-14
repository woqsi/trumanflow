"""Redaction, on by default. Recordings hold secrets; this removes the ones a name or a pattern can find.

Request values fall into three classes:
* **Secret**: the field's name is sensitive (or `--redact-field`), the value has a known secret shape, or it's a
  cookie, an auth header, a sensitive path segment or fragment value. Replaced everywhere in the tape with a
  consistent placeholder (`tfredacted-cookie-3`), also in its HTML-escaped, JSON-escaped, `\\uXXXX`-escaped and
  URL-encoded forms, so the same session cookie or CSRF token maps to the same placeholder and the replay
  still hangs together.
* **Unclassified body value** (a search box posted as a form, a message): replaced in that request's body
  only, and compared by keyed hash. The page text that shows it back is left alone.
* **Unclassified query value** (`?q=laptop`): kept as is. It's in the URL bar and the page's own links anyway.

Responses are searched too: secret-named JSON keys, HTML attributes and inputs, JS literals, and secret shapes
(API keys, JWTs, PEM keys, emails, card numbers, phone numbers).

This is best-effort. Personal data in page text ("Welcome back, Jane") is not found by patterns: record with
test accounts, run `trumanflow scan`, and read a tape before sharing it.
"""

from __future__ import annotations

import base64
import bisect
import html
import json
import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Iterable
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from .decode import FULL_SCAN_CHARS, MAX_LAYERS, Layers, first_char, has_escapes
from .decode import apply as apply_spans
from .forms import build_multipart, is_multipart, parse_multipart
from .values import (
    COMPOUND_PAIRS,
    PERSONAL_PAIRS,
    annotate,
    describes_secret,
    field_name,
    inside,
    keyed_hash,
    last_key,
    last_name,
    name_parts,
    name_words,
    nested_match,
    random_looking,
    same_field,
    wire_forms,
)

PLACEHOLDER_RE = re.compile(r"tfredacted-[a-z]+-\d+")

SENSITIVE_HEADERS = {
    "cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-csrftoken", "x-amz-security-token", "x-goog-api-key",
}
SENSITIVE_HEADER_PARTS = ("auth", "key", "token", "secret", "session", "signature", "credential", "csrf", "xsrf",
                          "password")
NOT_SECRET_HEADERS = {"sec-websocket-key", "sec-websocket-accept", "keep-alive", "x-content-type-options"}
# Two classes of field names (A1.7). A substring anywhere, or a whole word (lastName -> last, name).
# * Credential names: the value is replaced everywhere in the tape (page text, URLs, every echo).
CREDENTIAL_PARTS = ("passw", "passwd", "pwd", "token", "secret", "apikey", "api_key", "api-key", "session", "csrf",
                    "xsrf", "otp", "ssn", "cvv", "cvc", "signature", "credential", "privatekey", "private_key",
                    "accesskey", "access_key", "cardnumber", "card_number", "card-number",
                    "device_code", "devicecode", "device-code", "user_code", "usercode",
                    "user-code", "passcode", "passphrase")  # OAuth device flow (A4.3), in every spelling (QA r5 item 16)
CREDENTIAL_WORDS = {"pin", "card", "auth", "ssn", "otp", "cvv", "cvc", "csc", "cvn", "cvd", "ccv", "totp", "mfa"}
_CARD_CODE_WORDS = frozenset({"cvv", "cvv2", "cvc", "cvc2", "csc", "cvn", "cvd", "ccv", "otp", "totp"})  # card codes (r15)
# Names about tokens that aren't one: token_type ("Bearer"), prompt_tokens, token_count (QA r2 item 8).
# Only token_type and token counts are noise by name. A plural key (`access_tokens`, `tokens`) still holds tokens,
# unless it holds a number (`prompt_tokens: 1234`): see token_count_value (QA r3 item 1).
TOKEN_NOISE_RE = re.compile(r"tokens?[_-]?(?:type|count)s?", re.I)


def _denoise(name: str) -> str:
    return TOKEN_NOISE_RE.sub("", name)


def token_count_value(name: str, value) -> bool:
    """A number under a `*_tokens` name is a count (LLM usage, max_tokens), not a token."""
    num = isinstance(value, (int, float)) and not isinstance(value, bool) or \
        (isinstance(value, str) and bool(re.fullmatch(r"\d+", value.strip())))
    return num and bool(re.search(r"tokens$", str(name), re.I))
# * Personal names: hidden in the request (a placeholder, compared by keyed hash) but left in page text and URLs
#   that show the value back, so a typed city or name stays readable (QA #14). Patterns still catch emails, phone
#   and card numbers everywhere.
PERSONAL_PARTS = ("email", "phone", "mobile", "iban", "aadhaar", "passport", "birth")
PERSONAL_WORDS = {"code", "name", "first", "last", "surname", "address", "street", "city", "zip", "postal", "postcode",
                  "dob", "tel", "account", "routing", "tax", "pan", "license", "user", "username", "login", "nombre",
                  "correo"}
STRONG_PARTS = CREDENTIAL_PARTS + PERSONAL_PARTS  # either class (for callers of 0.1 drafts)
SENSITIVE_WORDS = CREDENTIAL_WORDS | PERSONAL_WORDS
# Names in other languages: a short built-in list (the README says longer lists aren't covered).
FOREIGN_SECRET_NAMES = ("contraseña", "contrasena", "clave", "passwort", "kennwort", "mot_de_passe", "motdepasse",
                        "senha", "parola", "wachtwoord", "токен", "пароль", "ключ", "密码", "密碼", "パスワード", "トークン",
                        "비밀번호")
# Response-side names: only what holds a secret (not personal words like "name", which would rewrite page text).
SECRET_KEY_RE = re.compile(r"(device[_-]?code|user[_-]?code|token|secret|passw|passwd|pwd|api[_-]?key|apikey|"
                           r"session|csrf|xsrf|otp|ssn|"
                           r"card_?number|cvv|cvc|access[_-]?key|refresh|private[_-]?key|client[_-]?secret|credential|"
                           r"signature)", re.I)
SENSITIVE_PATH_SEGMENTS = ("reset", "token", "invite", "verify", "magic", "auth", "confirm", "activate")


def _words(name: str) -> list[str]:
    return re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name).lower())


def _two_words(name: str, pairs) -> bool:
    """A two-word name in any spelling, by its words: `access-key`, `Access Key`, `pass_word`, `e-mail`, full-width
    `ａｐｉｋｅｙ`). Only the real split counts: `use_rcode` and `ui_banner` aren't (r14_42, review F)."""
    w = name_words(name)
    return any(p in pairs for p in zip(w, w[1:])) or any(x in {a + b for a, b in pairs} for x in w)


def credential_name(name: str) -> bool:
    if describes_secret(name):  # `password_hint`, `api_key_name`, `session_timeout` (QA r15_20)
        return False
    name = _denoise(unicodedata.normalize("NFKC", name))
    n = name.lower()
    if any(p in n for p in CREDENTIAL_PARTS) or any(f in n for f in FOREIGN_SECRET_NAMES):
        return True
    return _two_words(name, COMPOUND_PAIRS) or any(w in CREDENTIAL_WORDS for w in _words(name))


def personal_name(name: str) -> bool:
    n = unicodedata.normalize("NFKC", name).lower()
    return not credential_name(name) and (any(p in n for p in PERSONAL_PARTS) or _two_words(name, PERSONAL_PAIRS) or
                                          any(w in PERSONAL_WORDS for w in _words(name)))


def sensitive_name(name: str) -> bool:
    """Either class: a credential or a personal name."""
    return credential_name(name) or personal_name(name)


def secret_key_name(name: str) -> bool:
    """A response key, HTML attribute or JS property whose value is a secret, by its own name or any name it's
    nested under, however written (`name_parts`: `token.value`, `password[new]`). `auth` only as a whole word, so
    `author` isn't one (QA #57 item 11)."""
    return nested_match(name, _secret_key_part) if name_parts(name) else _secret_key_part(name)


def _secret_key_part(name: str) -> bool:
    if describes_secret(name):
        return False
    name = _denoise(unicodedata.normalize("NFKC", name))
    if _two_words(name, COMPOUND_PAIRS):  # `Access Key`, `card-number`, `pass_word` (r14_42)
        return True
    if set(name_words(name)) & _CARD_CODE_WORDS:  # `{"csc": …}`, `cvd`, `ccv` (Review, r15)
        return True
    return bool(SECRET_KEY_RE.search(name)) or any(f in name.lower() for f in FOREIGN_SECRET_NAMES) or \
        any(w in ("auth", "authorization") for w in _words(name.replace("-", "_")))


# Request field names that are structure, not user data.
DEFAULT_KEEP_FIELDS = {"operationName", "_method", "utf8", "commit", "submit", "action", "format", "lang", "locale",
                       "page", "per_page", "page_size", "limit", "offset", "sort", "order", "direction"}

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
KEY_RES = [
    re.compile(r"\b(sk|pk|rk)[-_](live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}"),  # OpenAI, Anthropic, Stripe
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),  # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),  # Slack
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS key id
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),  # Google
    re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{30,}"),  # Hugging Face
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),  # GitLab
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),  # npm
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),  # SendGrid
    re.compile(r"\b(?:SK|AC)[0-9a-f]{32}\b"),  # Twilio
    re.compile(r"\bwhsec_[A-Za-z0-9+/=]{24,}"),  # Stripe webhook secret
    re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),  # Slack webhook
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),  # PEM
    re.compile(r"\bMII[A-Za-z0-9+/]{40,}={0,2}"),  # a DER private key in base64 without its PEM armour
    re.compile(r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+]*[/+])(?=[A-Za-z0-9/+]*[a-z])(?=[A-Za-z0-9/+]*[A-Z])"
               r"(?=[A-Za-z0-9/+]*\d)[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])"),  # AWS secret access key
]
# A secret that is only part of the match: the value after AccountKey= (Azure), a password in a URL.
KEY_PART_RES = [
    re.compile(r"(?i)\bAccountKey=([A-Za-z0-9+/=]{20,})"),
    re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z0-9+.-]+://[^:/\s@\"']+:([^@/\s\"']{4,})@"),
]
BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{12,})")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b")  # bounded: linear (Review R5)
_EMAIL_LOCAL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")


def email_spans(text: str):
    """EMAIL_RE's matches, each widened left over the whole local part as the unbounded pattern would take it, so a
    long one (VERP, unsubscribe addresses) is hidden whole while the search stays linear (diff review #5)."""
    text = text.translate(_DOTS)  # same length: spans still fit the caller's text
    prev = pos = 0
    while True:
        m = EMAIL_RE.search(text, pos)
        if not m:
            return
        a = m.start()
        while a > prev and text[a - 1] in _EMAIL_LOCAL:
            a -= 1
        at = text.index("@", m.start())
        while a < at and not (text[a].isalnum() or text[a] == "_"):
            a += 1  # the old pattern started at a word boundary: not on a leading dot or %
        if a < at:  # no word character before @ (`-@angular.core`): not an address (third review pass #7)
            prev = pos = m.end()
            yield a, m.end()
        else:  # search again just past this @, so `-@jane.doe@corp.io` still finds the address (fourth pass #2)
            pos = at + 1
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "redacted.invalid", "sentry.io", "w3.org")


def safe_email(addr: str) -> bool:
    """An address at a safe domain or a subdomain of one (mail.example.com), never one that only ends in the same
    letters (datasentry.io, bigexample.com: QA r10_61)."""
    domain = addr.rsplit("@", 1)[-1].lower().rstrip(".")
    return any(domain == d or domain.endswith("." + d) for d in SAFE_EMAIL_DOMAINS)
PHONE_RE = re.compile(r"(?<![\w.+])(\+\d{1,3}[\s.-]?)?(\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?![\w-]|\.\d)")
# International numbers in E.164 style with a + prefix: +44 20 7946 0958, +91 98765 43210 (item 17).
INTL_PHONE_RE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[\s.-]?\(?\d{1,5}\)?){2,5}(?![\w])")
CARD_RE = re.compile(r"(?<![\d.-])(?:\d[ .-]{0,3}){12,18}\d(?![\d])")
SCRIPT_MIME = ("javascript", "ecmascript", "css", "wasm", "font", "image/", "audio/", "video/")
BINARY_MIME = ("font", "image/", "audio/", "video/", "wasm", "octet-stream", "pdf", "zip")
# JS and inline-config literals: apiKey: "…", "token": '…', localStorage.setItem('session_jwt', '…')
# the name starts at a word start: tried inside a long word it made collection quadratic (QA r10_38: 0.9 MB, >300 s)
# the name is taken from the start of its whole run (linear), then read from its first letter, as before:
# `2fa_secret` is fa_secret, `--csrf-token` is csrf-token (third review pass #1)
JS_LITERAL_RE = re.compile(r"""["']?(?<![\w$-])([\w$-]+)["']?\s*[:=]\s*(["'])([^"'\\\n]{4,300})\2""")
_NAME_START = re.compile(r"[^\W\d]|\$")  # any letter, so `пароль:` and `"密码":` are names too (Review)
# Inline assets (`data:image/svg+xml,...`) hold path numbers, not user data: no secret shapes inside them (Review)
# a quoted one runs to its quote (SVG inside holds spaces); an unquoted one to whitespace or a bracket
# Only images and fonts: `data:text/csv,...` and `data:application/json,...` export links hold the user's records,
# and are redacted like any text (QA r11_01)
# a quoted one runs to its own closing quote, and only if that quote is there (an unclosed `'data:image/` in prose
# isn't an asset: r11 review); an unquoted one to whitespace or a bracket
_DATA_URI = re.compile(
    r"(?<=\")data:image/svg\+xml[^,\"]*,\s*(?:<|%3C)[^\"]*(?=\")"      # a quoted SVG, to its own closing quote
    r"|(?<=')data:image/svg\+xml[^,']*,\s*(?:<|%3C)[^']*(?=')"
    r"|data:(?:image|font)/[\w.+-]+[;,][^\"'\s)<>]*(?=[\"'\s)<>]|$)"   # any other: no whitespace, then a quote or end
    , re.I)


def _asset_ranges(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in _DATA_URI.finditer(text)] if "data:" in text.lower() else []


def _inside(ranges, a: int, b: int) -> bool:
    from bisect import bisect_right
    j = bisect_right(ranges, (a, float("inf"))) - 1
    return j >= 0 and ranges[j][0] <= a and b <= ranges[j][1]
# Dots IDNA reads as `.`: `jane@example.com。attacker.io` is at attacker.io, not example.com (Review)
_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
SET_ITEM_RE = re.compile(r"""setItem\(\s*["']([^"']+)["']\s*,\s*(["'])([^"'\\\n]{4,300})\2""")
TAG_RE = re.compile(r"<[A-Za-z][^<>]*>")
ATTR_RE = re.compile(r"""(?<![\w:.-])([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
GQL_ARG_RE = re.compile(r'(?<!\w)(\w+)\s*:\s*"((?:[^"\\]|\\.)*)"')


def card_like(s: str) -> bool:
    """A Luhn-valid card number, not a float: a single "." with no other separator is a decimal (0.4763532086...)."""
    if s.count(".") == 1 and not re.search(r"[ -]", s):
        return False
    return luhn_ok(s)


def intl_phone(s: str) -> bool:
    return 8 <= sum(c.isdigit() for c in s) <= 15


def luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    # Unseparated digit runs only count at 15-16 digits (Amex, Visa, Mastercard): 13-digit runs are usually
    # millisecond timestamps and 18-19 digit runs are usually IDs.
    if digits.isdigit() and not 15 <= len(d) <= 16:
        return False
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def token_like(v: str) -> bool:
    """Looks like a generated secret rather than a word: long, or mixes letters and digits."""
    return len(v) >= 16 or (len(v) >= 8 and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v)))


def harmless(value: str) -> bool:
    """Values that cannot carry a secret or personal data."""
    v = value.strip()
    return v == "" or v.lower() in {"true", "false", "on", "off", "yes", "no", "null", "none", "0", "1"} \
        or bool(re.fullmatch(r"\d{1,3}", v)) or bool(PLACEHOLDER_RE.fullmatch(v))


def _values_re(values) -> str:
    """Known values as one pattern, longest first. Digit-only secrets go in one group that matches only a whole
    number, so an OTP `472913` doesn't rewrite the order number `14729135` (r15); one shared boundary for the
    group keeps it fast with many of them (Review)."""
    vals = sorted(values, key=len, reverse=True)
    words = [re.escape(v) for v in vals if not v.isdigit()]
    digits = [v for v in vals if v.isdigit()]
    if digits:
        words.append(r"(?<!\d)(?:" + "|".join(digits) + r")(?!\d)")
    return "|".join(words)


def _alternation(d: dict):
    return re.compile(_values_re(d)) if d else None


_NUMBER_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?:[eE][+-]?\d{1,4})?(?![\d\w]|\.\d)")


def _num_key(v: str) -> str | None:
    """A number's exact value as a key (472913, 472913.0 and 4.72913E5 are one), for numbers of 4+ significant digits;
    None for anything else."""
    v = str(v).strip()
    if not re.fullmatch(r"\d+(?:\.\d+)?(?:[eE][+-]?\d{1,4})?", v):
        return None
    try:
        d = Decimal(v).normalize()
    except InvalidOperation:
        return None
    t = d.as_tuple()
    return None if len(t.digits) < 4 or abs(t.exponent) > 100 else format(d, "f")


LINK_WINDOW = 2048  # how far after `name=` a hidden URL value is decoded
MAX_URL_DEPTH = 5  # URLs carried in URLs, followed this deep (review bug 10: 2 wasn't enough)


_PERSONAL_KINDS = frozenset({"email", "phone", "card", "field"})  # placeholder kinds of personal values


_XML_ELEMENT = re.compile(r"<([A-Za-z_][\w.:-]{0,60})(?:\s[^<>]{0,500})?>(?:<!\[CDATA\[([^\]]{4,300})\]\]>|([^<]{4,300}))"
                          r"</\1\s*>")
_TEXTAREA = re.compile(r"<textarea\b([^<>]{0,500})>([^<]{4,2000})</textarea", re.I)
_STYLE_CLOSE = re.compile(r"</style", re.I)
_SCRIPT_OPEN = re.compile(r"<script\b", re.I)
_SCRIPT_CLOSE = re.compile(r"</script", re.I)
_JSON_TYPE = re.compile(r"type\s*=\s*[\"']?application/(?:ld\+)?json\b", re.I)


def _json_scripts(text: str):
    """The bodies of JSON script blocks (`type="application/json"`, JSON-LD), in one pass: each opening tag's `>` and
    its `</script` are found once, and an unclosed tag ends the search (r14 review J: the regex was quadratic)."""
    pos = 0
    while (m := _SCRIPT_OPEN.search(text, pos)) is not None:
        gt = text.find(">", m.end())
        if gt < 0:
            return
        close = _SCRIPT_CLOSE.search(text, gt + 1)
        if close is None:
            return
        if _JSON_TYPE.search(text, m.end(), gt):
            yield text[gt + 1:close.start()]
        pos = close.end()


_HINT_STEMS = (r"pass|pwd|token|secret|session|csrf|xsrf|otp|ssn|cvv|cvc|signature|credential|key|pin|card|auth|"
               r"code|sid|jwt|bearer")


class _Hints:
    """Where credential-ish words occur in a text, found once: a JS value's parents are read only near one."""

    def __init__(self, text: str, rx):
        self.text, self.rx, self.pos = text, rx, None

    def near(self, i: int, span: int = 800) -> bool:
        if self.pos is None:
            self.pos = [m.start() for m in self.rx.finditer(self.text)]
        k = bisect.bisect_left(self.pos, max(0, i - span))
        return k < len(self.pos) and self.pos[k] < i
_BRACKET_ASSIGN = re.compile(
    r"(?<![\w$.\]'\"])((?:[\w$]+)(?:\s*(?:\.[\w$]+|\[\s*['\"][^'\"\]]{1,60}['\"]\s*\]))*)"  # the chain before it
    r"\s*\[\s*['\"]([\w$-]{1,60})['\"]\s*\]\s*=\s*(['\"])([^'\"\\\n]{4,300})\3")
def _chain_before(text: str, start: int) -> list[str]:
    """The dotted or bracketed chain right before `start` (`form.password.` or `state['password'][`), read backward
    by hand within 200 characters: linear, where a `$`-anchored regex search was quadratic (r14 review J)."""
    lo, i, out = max(0, start - 200), start, []
    if i > lo and text[i - 1] in "'\"":  # inside a bracket: `['new']` starts just before the name
        i -= 1
        while i > lo and text[i - 1] in " \t":
            i -= 1
        if not (i > lo and text[i - 1] == "["):
            return out
        i -= 1
    while i > lo:
        j = i
        while j > lo and text[j - 1] in " \t":
            j -= 1
        if j > lo and text[j - 1] == ".":
            j -= 1
            while j > lo and text[j - 1] in " \t":
                j -= 1
            if j > lo and text[j - 1] == "]":  # `obj["a"].password`: the bracket is read next
                i = j
                continue
            k = j
            while k > lo and (text[k - 1].isalnum() or text[k - 1] in "_$"):
                k -= 1
            if k == j:
                break
            out.append(text[k:j])
            i = k
        elif j > lo and text[j - 1] == "]":
            b = text.rfind("[", max(lo, j - 64), j - 1)
            inner = text[b + 1:j - 1].strip() if b >= 0 else ""
            if len(inner) < 2 or inner[0] not in "'\"" or inner[-1] != inner[0]:
                break
            out.append(inner[1:-1])
            i = b
        else:
            if j < i and not out:
                break
            k = j
            while k > lo and (text[k - 1].isalnum() or text[k - 1] in "_$"):
                k -= 1
            if k < j and (j == i or out):
                out.append(text[k:j])
            break
    return list(reversed(out))


def _enclosing_path(text: str, start: int, name: str) -> str:
    """`name` at `start` with the names it's nested under in JS or GraphQL source: a dotted or bracketed chain right
    before it (`form.password.new`, `state['password']['new']`) and the keys of the objects it sits inside
    (`{password: {new: …}}`), up to four levels and 800 characters back."""
    head = _chain_before(text, start)
    if head:
        return ".".join([*head, name])
    outer = []
    depth, i, lo = 0, start - 1, max(0, start - 800)
    while i >= lo and len(outer) < 4:
        c = text[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                k = re.search(r"([\w$-]+)['\"]?\s*[:=]\s*\(?\s*$", text[max(0, i - 80):i])
                if not k:
                    break
                outer.append(k.group(1))
            else:
                depth -= 1
        i -= 1
    return ".".join([*reversed(outer), *head, name])


class _Num(float):
    """A JSON number that remembers how it was written (4.72913e5 stays 4.72913e5, not 472913.0)."""
    lit: str

    def __new__(cls, text: str):
        o = super().__new__(cls, text)
        o.lit = text
        return o

    def __str__(self):
        return self.lit

    __repr__ = __str__


def _keep_names(names) -> set[str]:
    """--keep-field names as given, a literal key written `[a.b]` or `["a.b"]` normalised to `["a.b"]`."""
    out = set()
    for n in names:
        if re.fullmatch(r"\[[^\]\[\"]*\]", n):
            n = json.dumps(n[1:-1], ensure_ascii=False).join("[]")
        out.add(n)
    return wire_forms(out) - {"[]"}  # `user["notes"]` is also kept as the form writes it, `user[notes]` (r14_45's class)


def _runs_in(parts: tuple, run: tuple) -> bool:
    """`run` occurs in `parts` as consecutive names: `user.notes` in `user.notes.first`."""
    n = len(run)
    return any(parts[i:i + n] == run for i in range(len(parts) - n + 1))


def _field_names(names) -> set[str]:
    """Field names from the command line, plus the literal key of a `["a.b"]` or `[a.b]` form (QA r7 item 10)."""
    out = set()
    for n in names:
        out.add(n)
        # `user[notes]` on the command line becomes `user["notes"]`; a form's wire name is `user[notes]` (r13 review)
        out.add(re.sub(r'\["((?:[^"\\]|\\.)*)"\]', lambda m: "[" + json.loads('"' + m.group(1) + '"') + "]", n))
        k = last_key(n) if n.startswith("[") else None
        if k is None and re.fullmatch(r"\[[^\]\[\"]*\]", n):
            k = n[1:-1]
        if k:
            out.add(k)
    return out


def _loads_lit(text: str):
    """json.loads keeping each number's literal: str() of a parsed number is the text the body had."""
    return json.loads(text, parse_float=_Num, parse_int=_Num)


def _dumps_exact(obj) -> str:
    """json.dumps, with Decimal numbers written exactly as they were read (25.000000000000001 stays that)."""
    nums: list[str] = []

    def mark(o):
        if isinstance(o, (Decimal, _Num)):
            nums.append(str(o))
            return f"\x00tfnum{len(nums) - 1}\x00"
        if isinstance(o, dict):
            return {k: mark(v) for k, v in o.items()}
        if isinstance(o, list):
            return [mark(v) for v in o]
        return o
    out = json.dumps(mark(obj), separators=(",", ":"), ensure_ascii=False)
    return re.sub(r'"\\u0000tfnum(\d+)\\u0000"', lambda m: nums[int(m.group(1))], out)


class Redactor:
    def __init__(self, keep_fields: Iterable[str] = (), keep_headers: Iterable[str] = (), key: bytes | None = None,
                 hash_secrets: bool = False, redact_fields: Iterable[str] = ()):
        self.key = key
        self.hash_secrets = hash_secrets
        self.redact_fields = _field_names(redact_fields)
        self._redact_parts = {p for p in (name_parts(f) for f in self.redact_fields) if len(p) > 1}
        self.hashed = 0
        self.keep_fields = set(DEFAULT_KEEP_FIELDS) | _keep_names(keep_fields)
        self._keep_given = tuple(_keep_names(keep_fields))
        self.keep_headers = {h.lower() for h in keep_headers}
        self.secrets: dict[str, str] = {}  # value -> placeholder (secret class: replaced everywhere)
        # 3-digit codes (a card's CVC) found under a credential name: replaced where a field of a credential name
        # holds them and in an HTML page's text, never as a bare number in CSS, scripts or other JSON numbers, where
        # `000`, `100` or `400` are colours, sizes and counts (Review, r15)
        self.tiny: dict[str, str] = {}
        self.kept_values: set[str] = set()  # values of --keep-field fields: kept everywhere
        # QA r4 item 3: personal-named query values hidden in a request's own URL, one placeholder each, so the
        # same value is hidden in Referer, Location and links in later pages too (and a link still leads to it)
        self.url_personal: dict[tuple[str, str], str] = {}
        self._link_re = None
        self.counts: dict[str, int] = {}
        self._base: dict[str, int] = {}  # the highest placeholder number per kind already on the tape
        self._known = self._known_tokens = self._short = None

    # ---- placeholders --------------------------------------------------------
    def _new(self, kind: str) -> str:
        self.counts[kind] = self.counts.get(kind, 0) + 1
        # on a tape redacted before, new placeholders come after the ones already there: a value hidden now never
        # shares a placeholder with another one hidden then (QA r7 lead 1)
        p = f"tfredacted-{kind}-{self._base.get(kind, 0) + self.counts[kind]}"
        return f"{p}@redacted.invalid" if kind == "email" else p

    def ph(self, value: str, kind: str) -> str:
        if value in self.secrets:
            return self.secrets[value]
        if PLACEHOLDER_RE.fullmatch(value):
            return value
        p = self._new(kind)
        self.secrets[value] = p
        return p

    def collect(self, value, kind: str, named: bool = False):
        """A secret value. `named`: the caller found it under a credential name, so a short code (a 3-digit card
        security code, a 4-digit PIN) is one however short; only a value of one or two digits can't be (r15)."""
        if value is None:
            return
        value = str(value)
        v = value.strip()
        if named and v.isdigit() and len(v) == 3:
            if v not in self.tiny:
                self.tiny[v] = self._new(kind)
            return
        if named and v.isdigit() and len(v) >= 4:
            self.ph(v, kind)
            return
        if harmless(value) or len(value) < 4 and not value.isdigit():
            return
        self.ph(value, kind)

    # ---- names ----------------------------------------------------------------
    def sensitive_header(self, name: str) -> bool:
        n = name.lower()
        if n in self.keep_headers or n.startswith(":") or n in NOT_SECRET_HEADERS:
            return False
        return n in SENSITIVE_HEADERS or any(p in n for p in SENSITIVE_HEADER_PARTS)

    def keep_field(self, name: str) -> bool:
        """--keep-field targets exactly (QA r8 N11): `[a.b]` (or `["a.b"]`) the literal key "a.b" only; `a.b` the
        nested path only; a plain name (`zone`) a field of that name at any depth. Keeping is a leak when it's wider
        than asked, so a dotted name never reaches a literal key."""
        if not name:
            return False
        if name in self.keep_fields:
            return True
        if name.endswith('"]') and '["' in name:
            return json.dumps(last_key(name), ensure_ascii=False).join("[]") in self.keep_fields
        # the same nested path spelled another way: `user.notes` keeps the form's `user[notes]` (QA r14)
        return last_name(name) in self.keep_fields or same_field(self._keep_given, name)

    def secret_field(self, name: str) -> bool:
        """A credential name (or --redact-field): the value is replaced everywhere."""
        if self.keep_field(name):
            return False
        # its own name or any it's nested under, however spelled (`password[]`, `user.password`, `password.new`,
        # `reg[plainPassword][first]`, encoded): one rule (QA r13_53, r14_01)
        return nested_match(name, credential_name) or self.user_redacted(name)

    def _resp_secret(self, name: str) -> bool:
        """A response-side name (JSON key, JS property, HTML attribute) whose value is secret: a credential name, or a
        --redact-field name (hidden everywhere, README; r14 review H)."""
        return secret_key_name(name) or self.user_redacted(name)

    def _hint_re(self):
        """Words near which a JS value may sit under a secret parent: the credential stems and --redact-field names."""
        if getattr(self, "_hints", None) is None:
            extra = sorted({w for f in self.redact_fields for p in name_parts(f) for w in name_words(p) if len(w) > 2})
            self._hints = re.compile("|".join([_HINT_STEMS, *map(re.escape, extra)]), re.I)
        return self._hints

    def user_redacted(self, name: str) -> bool:
        """A --redact-field name, or under one (`user[notes][0]` under `user[notes]`, r14_44), in a request or a
        response: the field is secret everywhere (README)."""
        if not self.redact_fields:
            return False
        parts = name_parts(name)
        return bool({name, last_key(name), last_name(name), field_name(name), *parts} & self.redact_fields) or \
            any(_runs_in(parts, f) for f in self._redact_parts)

    def personal_field(self, name: str) -> bool:
        """A personal name: hidden in the request only (A1.7)."""
        if self.keep_field(name):
            return False
        return nested_match(name, personal_name)  # `user.name`, `name[first]`, `email[0]`

    # ---- pass 1: collect secrets -----------------------------------------------
    def _collect_pairs(self, pairs, kind: str):
        pairs = list(pairs)
        self._collect_oauth_pairs(pairs)
        for k, v in pairs:
            if self.keep_field(k) and k not in DEFAULT_KEEP_FIELDS and v:
                self.kept_values.add(str(v))
            elif self.secret_field(k) and not token_count_value(k, v):
                self.collect(v, kind, named=True)

    def _collect_oauth_pairs(self, pairs):
        """A3.2: `code` next to `state` in a form body (OAuth form_post) is a credential, like A2.3's query."""
        names = {k for k, _ in pairs}
        if "code" in names and names & {"state", "redirect_uri"}:
            for k, v in pairs:
                if k == "code":
                    self.collect(v, "param")

    def _collect_json_names(self, obj, path: str, kind: str, under_secret: bool = False):
        """Secret-named leaves are secrets, and so is everything under a secret-named container ("credentials",
        "tokens", "api_tokens": [...]), numbers under a `*_tokens` name excepted (counts)."""
        if isinstance(obj, dict):
            if "code" in obj and ("state" in obj or "redirect_uri" in obj) and isinstance(obj["code"], str):
                self.collect(obj["code"], "param")  # A3.2: an OAuth code next to state in a JSON body
            for k, v in obj.items():
                k = str(k)  # a literal dotted key is one key, as the diff writes it (QA r6 item 14)
                child = f"{path}[{json.dumps(k, ensure_ascii=False)}]" if re.search(r"[.\[\]]", k) or not k else \
                    (f"{path}.{k}" if path else k)
                # everything under a pure container (`credentials`, `secrets`) is secret; under any other
                # credential name only its direct values are, by the parent rule (`nested_match`), so a
                # `session` object's `user.name` and `theme` aren't replaced across the tape (r14 review B)
                sub = under_secret or (k.lower() in ("credentials", "secrets", "secret") and
                                       not self.keep_field(child))
                self._collect_json_names(v, child, kind, sub)
        elif isinstance(obj, list):
            for v in obj:
                self._collect_json_names(v, path, kind, under_secret)
        elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
            if any(token_count_value(part, obj) for part in path.split(".")):
                return  # prompt_tokens: 1234, max_tokens: 1024, or a count inside a "tokens" object
            # the whole path: a dotted literal key `{"password.new": …}` is under password (r14 review)
            hit = under_secret or (self._resp_secret(path) if kind == "token" else self.secret_field(path))
            if hit and not self.keep_field(path):
                self.collect(str(obj), kind, named=True)

    def _collect_graphql_text(self, text: str):
        for m in GQL_ARG_RE.finditer(text or ""):
            # an inline argument nested in an object (`reset(password: {new: "…"})`) is read with its parents
            name = _enclosing_path(text, m.start(), m.group(1))
            if self.secret_field(name) or secret_key_name(name):
                try:
                    self.collect(json.loads(f'"{m.group(2)}"'), "graphql", named=True)
                except ValueError:
                    self.collect(m.group(2), "graphql", named=True)

    def _collect_embedded_json(self, text: str):
        try:
            self._collect_json_names(_loads_lit(text.strip()), "", "token")
        except (ValueError, RecursionError):
            pass

    def _collect_oauth_code(self, url: str):
        """An OAuth authorization code (A2.3): `code` next to `state` or `redirect_uri` in a query string is a
        credential, replaced everywhere, the 302's Location included."""
        try:
            pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        except ValueError:
            return
        names = {k for k, _ in pairs}
        if "code" in names and names & {"state", "redirect_uri"}:
            for k, v in pairs:
                if k == "code":
                    self.collect(v, "param")

    def _collect_url(self, e: dict, url: str):
        p = urlsplit(url)
        self._collect_oauth_code(url)
        for seg in (p.path or "").split("/"):  # path parameters (`/cart;jsessionid=<hex>`) read like query pairs
            for part in seg.split(";")[1:]:
                k, sep, v = part.partition("=")
                if sep and v and (self.secret_field(k) or secret_key_name(k) or token_like(unquote(v))):
                    self.collect(unquote(v), "param")
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            if k in ("variables", "extensions") and v.strip().startswith("{"):
                try:
                    self._collect_json_names(_loads_lit(v), k, "graphql")  # numbers as written (N6); r14_46
                except ValueError:
                    pass
            elif k == "query":
                self._collect_graphql_text(v)
            if self.secret_field(k):
                self.collect(v, "param", named=True)
            elif self.personal_field(k) and v and not harmless(v) and not PLACEHOLDER_RE.fullmatch(v):
                if (k, v) not in self.url_personal:
                    self.url_personal[(k, v)] = self._new("field")
        if p.fragment and "=" in p.fragment:
            for k, v in parse_qsl(p.fragment, keep_blank_values=True):
                if self.secret_field(k) or secret_key_name(k) or token_like(v):
                    self.collect(v, "fragment")
        segs = (p.path or "/").split("/")
        for i, s in enumerate(segs):
            if not s:
                continue
            raw = unquote(s)
            prev = segs[i - 1].lower() if i else ""
            shaped = any(r.fullmatch(raw) for r in KEY_RES) or bool(JWT_RE.fullmatch(raw))
            after_sensitive = any(prev == w or prev == w + "s" or prev.startswith((w + "-", w + "_"))
                                  for w in SENSITIVE_PATH_SEGMENTS)
            # A2.4: after a sensitive segment, only a random-looking value is a token; /reset/password is a route
            # A3.1: 6+ digits after those segments is a one-time code too (/verify/482913)
            if PLACEHOLDER_RE.fullmatch(raw):
                continue  # already hidden: its hash from the first pass stays (QA r8 N4)
            if shaped or (after_sensitive and (random_looking(raw) or re.fullmatch(r"\d{6,}", raw))):
                self._path_secret(e, i, raw)

    def _collect_url_deep(self, url: str, depth: int = 0):
        """A URL and any URL or path carried in its query or fragment (`/login?next=/reset/<token>`, `#/reset/<t>`), by
        the same rules: a start URL's nested destination is redacted in trumanflow.json too (QA r8 lead 11)."""
        try:
            parts = urlsplit(url)
            self._collect_url({}, url)
        except ValueError:  # `http://[::1/...` isn't a URL Python can split: read it without the brackets (Review G6)
            fixed = url.replace("[", "").replace("]", "")
            if fixed != url:
                self._collect_url_deep(fixed, depth)
            return
        if depth >= MAX_URL_DEPTH:
            return
        try:
            values = [v for _, v in parse_qsl(parts.query, keep_blank_values=True)]
        except ValueError:
            values = []
        if parts.fragment:  # a hash-router path (`#/reset/<t>`) or a query in the fragment
            values.append(parts.fragment)
            try:
                values += [v for _, v in parse_qsl(parts.fragment, keep_blank_values=True)]
            except ValueError:
                pass
        for v in values:
            # a URL or path in any form: absolute, relative (`reset/<t>`, `go?token=<t>`), or encoded again
            # (`%252Freset%252F<t>`)
            seen = set()
            for _ in range(MAX_URL_DEPTH):
                if v in seen:
                    break
                seen.add(v)
                if "://" in v:
                    self._collect_url_deep(v, depth + 1)
                elif "/" in v or "?" in v or "#" in v:
                    self._collect_url_deep("http://x.invalid" + ("" if v.startswith("/") else "/") + v, depth + 1)
                v = unquote(v)

    def _path_secret(self, e: dict, i: int, raw: str):
        self.ph(raw, "path")
        if self.key is not None:
            e.setdefault("_tfValues", {}).setdefault("path", {})[str(i)] = keyed_hash(self.key, raw)

    def _collect_post(self, e: dict, post: dict):
        mime = (post.get("mimeType") or "").lower()
        text = post.get("text")
        if text is None:
            self._collect_pairs(((p.get("name", ""), p.get("value")) for p in post.get("params", []) or []), "field")
            return
        if post.get("_encoding") == "base64":
            return  # a binary body: left as recorded (the README says so)
        stripped = text.strip()
        # Multipart first: its part headers contain "=" and would otherwise be read as one url-encoded pair.
        if is_multipart(text, mime):
            mp = parse_multipart(text, post.get("mimeType") or "")  # the boundary is case-sensitive
            if mp:
                self._collect_pairs(((p.name, p.value) for p in mp[1] if p.filename is None), "multipart")
                return
        if "json" in mime or stripped.startswith(("{", "[")):
            try:  # numbers as written: 12345.00 is collected as 12345.00, not 12345.0 (QA r7 item 9)
                obj = _loads_lit(text)
                self._collect_json_names(obj, "", "field")
                if isinstance(obj, dict) and isinstance(obj.get("query"), str):
                    self._collect_graphql_text(obj["query"])
                if isinstance(obj, dict) and isinstance(obj.get("variables"), dict):
                    self._collect_json_names(obj["variables"], "variables", "graphql")
                return
            except (ValueError, RecursionError):  # a body nested thousands deep is unstructured (QA r7 item 12)
                pass
        if "x-www-form-urlencoded" in mime or ("=" in text and not stripped.startswith("<")):
            pairs = parse_qsl(text, keep_blank_values=True)
            self._collect_pairs(pairs, "field")
            for _, v in pairs:  # JSON inside a form field
                if v.strip().startswith(("{", "[")):
                    try:
                        self._collect_json_names(_loads_lit(v), "", "field")
                    except (ValueError, RecursionError):
                        pass

    def _collect_response_text(self, text: str, mime: str):
        hints = _Hints(text, self._hint_re())
        if "json" in mime:
            try:  # numbers as written, so a secret number is found in the text (4.72913e5: QA r6 item 12)
                self._collect_json_names(_loads_lit(text), "", "token")
            except (ValueError, RecursionError):
                pass
        pos = 0
        while (m := JS_LITERAL_RE.search(text, pos)) is not None:
            s = _NAME_START.search(m.group(1))
            if s is None:  # a name with no letter (`5:'...'`) isn't one: look again inside its "value" (fourth pass #3)
                pos = m.start(3)
                continue
            # with the names it's under: a dotted or bracketed chain before it (`form.password.new=`,
            # `state['password']['new']=`) and the objects it sits in (`{password: {new: '…'}}`) (r14 review)
            leaf = m.group(1)[s.start():]
            if self._resp_secret(leaf) or (hints.near(m.end(1)) and  # a stem in the name too: `{api: {key: …}}`
                                           self._resp_secret(_enclosing_path(text, m.start(1), leaf))):
                self.collect(m.group(3), "token")
            pos = m.end()
        for m in _BRACKET_ASSIGN.finditer(text):  # state['password']['new'] = '…' (r14 review)
            chain = re.sub(r"""\[\s*['"]([^'"\]]*)['"]\s*\]""", r".\1", m.group(1))  # `state['api']`
            if self._resp_secret(f"{chain}.{m.group(2)}"):
                self.collect(m.group(4), "token")
        for m in SET_ITEM_RE.finditer(text):
            if self._resp_secret(m.group(1)):
                self.collect(m.group(3), "token")
        head = text.lstrip("\ufeff \t\r\n")[:200].lower()
        xmlish = "xml" in mime or head.startswith("<?xml") or (
            head.startswith("<") and "html" not in mime and not head.startswith(("<!doctype html", "<html")))
        if xmlish:  # XML however it's served, but not HTML: `<auth-button>` is a custom element
            # an element whose name is secret (`<password>…</password>`, SOAP/XML APIs), and a named textarea's text
            for m in _XML_ELEMENT.finditer(text):
                local = m.group(1).rsplit(":", 1)[-1]
                if self._resp_secret(local):
                    self.collect(m.group(2) if m.group(2) is not None else html.unescape(m.group(3).strip()), "token",
                                 named=True)
        if "html" in mime or text.lstrip().startswith("<"):
            for m in _TEXTAREA.finditer(text):
                n = re.search(r"""\bname\s*=\s*["']?([^"'\s>]+)""", m.group(1), re.I)
                if n and self._resp_secret(n.group(1)):
                    self.collect(html.unescape(m.group(2).strip()), "token")
        if "html" in mime or text.lstrip().startswith("<"):
            # JSON inside the page: a JSON script block (Next.js `__NEXT_DATA__`, JSON-LD) or a data- attribute
            # holding JSON is read as JSON, nested names and all (r14 review)
            for body in _json_scripts(text):
                self._collect_embedded_json(body)
            # A3.2: an OAuth form_post page carries `code` next to `state` in sibling hidden inputs of one form
            for form in re.finditer(r"<form\b.*?</form>", text, re.S | re.I):
                inputs = {}
                for tag in TAG_RE.finditer(form.group(0)):
                    attrs = {a.group(1).lower(): (a.group(2) if a.group(2) is not None else a.group(3))
                             for a in ATTR_RE.finditer(tag.group(0))}
                    if tag.group(0).lower().startswith("<input") and attrs.get("name"):
                        inputs[attrs["name"]] = html.unescape(attrs.get("value", ""))
                self._collect_oauth_pairs(list(inputs.items()))
            for tag in TAG_RE.finditer(text):
                attrs = {a.group(1).lower(): (a.group(2) if a.group(2) is not None else a.group(3))
                         for a in ATTR_RE.finditer(tag.group(0))}
                named = attrs.get("name") or attrs.get("id") or ""
                for a, v in attrs.items():
                    if a in ("name", "id", "class", "type", "href", "src", "action", "rel", "for", "style"):
                        continue
                    if (a.startswith("data-") and (self._resp_secret(a) or self.user_redacted(a[5:]))) or \
                            (a in ("value", "content") and named and self._resp_secret(named)):
                        self.collect(html.unescape(v), "attribute")
                    elif a.startswith("data-") and html.unescape(v).lstrip().startswith(("{", "[")):
                        self._collect_embedded_json(html.unescape(v))
        for r in KEY_PART_RES:
            for m in r.finditer(text):
                self.collect(m.group(1), "key")

    def collect_entry(self, e: dict):
        req, resp = e.get("request", {}), e.get("response", {})
        for h in req.get("headers", []):
            n = h.get("name", "").lower()
            if n == "cookie":
                for part in h.get("value", "").split(";"):
                    if "=" in part:
                        self.collect(part.split("=", 1)[1].strip(), "cookie")
            elif self.sensitive_header(n):
                v = h.get("value", "")
                bm = BEARER_RE.match(v)
                self.collect(bm.group(2) if bm else v, "header" if n not in SENSITIVE_HEADERS else "auth")
        if resp.get("redirectURL"):
            self._collect_oauth_code(resp["redirectURL"])
        for h in resp.get("headers", []):
            n = h.get("name", "").lower()
            if n == "location":
                self._collect_oauth_code(h.get("value", ""))  # A2.3: a code in a Location header
                q = parse_qsl(urlsplit(h.get("value", "")).query, keep_blank_values=True)
                for k, v in q:
                    if k == "code":
                        self.collect(v, "param")
            if n == "set-cookie":
                first = h.get("value", "").split(";", 1)[0]
                if "=" in first:
                    self.collect(first.split("=", 1)[1].strip(), "cookie")
            elif self.sensitive_header(n):
                self.collect(h.get("value", ""), "header")
        for c in req.get("cookies", []) + resp.get("cookies", []):
            self.collect(c.get("value"), "cookie")
        self._collect_url(e, req.get("url", ""))
        if req.get("postData"):
            self._collect_post(e, req["postData"])
        content = resp.get("content", {})
        mime = (content.get("mimeType") or "").lower()
        text = content.get("text")
        if text and not any(b in mime for b in BINARY_MIME):
            if content.get("encoding") == "base64":
                try:
                    text = base64.b64decode(text).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    text = None
            if text:
                self._collect_response_text(text, mime)
        for m in e.get("_webSocketMessages", []) or []:
            if isinstance(m.get("data"), str):
                self._collect_response_text(m["data"], "json" if m["data"].lstrip().startswith("{") else "")

    # ---- pass 2: replace -----------------------------------------------------
    def _compile(self):
        # Longest first, so a token containing another is replaced whole. Digit-only values under 6 digits (PINs)
        # are replaced only as whole tokens, so prices and counts aren't mangled. Scripts and styles get only
        # token-like values, so a typed word never rewrites application code. Escaped echoes (HTML, JSON, percent,
        # JS, nested) are found by decoding the text, not by listing encodings (A7.5 B, `_layered`).
        allv = dict(self.secrets)
        short = [v for v in allv if v.isdigit() and len(v) < 6]
        vals = sorted((v for v in allv if len(v) >= 4 and v not in short), key=len, reverse=True)
        tokens = [v for v in vals if token_like(v)]
        self._all = allv
        self._known = re.compile(_values_re(vals)) if vals else None
        self._known_tokens = re.compile(_values_re(tokens)) if tokens else None
        self._short = re.compile(r"(?<![\w.])(" + "|".join(re.escape(v) for v in short) + r")(?![\w])") if short else None
        # A7.4c: a numeric secret echoed in another number format (472913.0, 4.72913E5, 0.472913e6) is the same value
        self._num_secrets: dict[str, str] = {}
        for v, p in self.secrets.items():
            d = _num_key(v)
            if d is not None:
                self._num_secrets.setdefault(d, p)
        # On a decoded layer, each value is also searched with + for its spaces (a query string's spelling)
        self._lay_vals = {v: allv[v] for v in vals}
        self._lay_tokens = {v: p for v, p in self._lay_vals.items() if token_like(v)}
        # A spaced value written form-encoded (`saved=blue+sky`), on the raw text and on decoded layers (N12): only as
        # a whole form value, after `=` and up to `&`, a quote or whitespace, so `a+b+c` in code or `blue+skyline`
        # is left alone (review of N12)
        plus = {v.replace(" ", "+"): allv[v] for v in vals if " " in v}

        def form_values(d):
            return re.compile(r"(?<==)(" + "|".join(re.escape(v) for v in sorted(d, key=len, reverse=True))
                              + r")(?=[&#\"'\s<>]|$)") if d else None
        self._plus_vals = plus
        self._plus = form_values(plus)
        self._plus_tokens = form_values({v: p for v, p in plus.items() if token_like(v)})
        self._lay_known = _alternation(self._lay_vals)
        self._lay_known_tokens = _alternation(self._lay_tokens)
        # `name=value` of a URL-hidden personal value, wherever a later page or script writes that URL, in any
        # encoding (QA r5 item 4, r6 item 7, A7.5 B): the name and its separator are found on every decoded layer
        self._link_vals: dict[str, list[tuple[str, str]]] = {}
        for (k, v), ph in self.url_personal.items():
            if v not in self.secrets:
                self._link_vals.setdefault(k.lower(), []).append((v, ph))
        for k in self._link_vals:
            self._link_vals[k].sort(key=lambda x: len(x[0]), reverse=True)
        names = sorted(self._link_vals, key=len, reverse=True)
        self._link_re = re.compile(r"(?i)[?&;](" + "|".join(re.escape(n).replace(r"\ ", "[ +]") for n in names)
                                   + r")=") if names else None
        # For bodies over FULL_SCAN_CHARS: decode only if a plain run of some value is there
        runs = set()
        for v in [*vals, *(v for vs in self._link_vals.values() for v, _ in vs)]:
            r = max(re.findall(r"[A-Za-z0-9]+", v) or [""], key=len)
            if len(r) >= 4:
                runs.add(r)
        self._runs = re.compile("|".join(re.escape(r) for r in sorted(runs, key=len, reverse=True))) if runs else None

    def _sub_known(self, m) -> str:
        return self._lay_vals.get(m.group(0)) or self._all[m.group(0)]

    def _layered(self, text: str, personal: bool) -> tuple[str, int]:
        """A7.5 B: find hidden values however the text escapes them. The text is decoded layer by layer (percent in
        any case, entities with or without `;`, JS and JSON escapes, a URL inside a URL); every match on any layer is
        mapped back to the exact raw text and replaced. URL-hidden values are found after their name on any layer,
        the value decoded from there on (so a name an entity-like spelling hides on a deeper layer, `&phone=`, still
        counts), and end wherever a word character doesn't continue them (`Ann` isn't hidden in `Annabel` or
        `Ann%61bel`). Returns (text, spans dropped by an overlap)."""
        layers = None
        if has_escapes(text):
            # over FULL_SCAN_CHARS, one layer is always decoded (a secret shape with only a separator escaped, `\/` or
            # `\u005f`, is found: QA r10_50), and the rest only when a plain run of a hidden value is there
            deep = len(text) <= FULL_SCAN_CHARS or (self._runs is not None and self._runs.search(text))
            layers = Layers(text, max_layers=MAX_LAYERS if deep else 1)
        texts = layers.texts if layers else [text]
        spans: list[tuple[int, int, str, int]] = []

        def add(k, a, b, rep, prio=0, echo=False):
            ra, rb = layers.raw_span(k, a, b) if k else (a, b)
            spans.append((ra, rb, rep, prio))
            if echo and text[ra:rb] != texts[k][a:b]:
                self.counts["echo"] = self.counts.get("echo", 0) + 1

        for k, t in enumerate(texts):
            if self._link_re is not None:
                for m in self._link_re.finditer(t):
                    vals = self._link_vals.get(m.group(1).replace("+", " ").lower())
                    if vals:
                        span = self._link_value(t, m.end(), vals)
                        if span:
                            add(k, m.end() + span[0], m.end() + span[1], span[2])
            if k == 0:
                continue  # the raw text's own secrets and shapes are replaced by scrub's passes
            known = (self._lay_known if personal and k == 1 else self._lay_known_tokens)
            if known is not None:
                for m in known.finditer(t):
                    add(k, m.start(), m.end(), self._lay_vals[m.group(0)], echo=True)
            plus = self._plus if personal else self._plus_tokens
            if plus is not None:
                for m in plus.finditer(t):
                    add(k, m.start(1), m.end(1), self._plus_vals[m.group(1)], echo=True)
            if personal and k == 1 and self._short is not None:
                for m in self._short.finditer(t):
                    add(k, m.start(1), m.end(1), self._all[m.group(1)])
            if personal and self._num_secrets:  # not in scripts: `n%20472913` there is code (Review R3)
                for m in _NUMBER_RE.finditer(t):
                    ph = self._num_secrets.get(_num_key(m.group(0)) or "")
                    if ph:
                        add(k, m.start(), m.end(), ph)
            # secret shapes: matched on the shape view (a decoded newline isn't whitespace there), named by the true
            # text, and given a placeholder only if the span is kept
            sv = layers.shape(k)

            def shape(a, b, kind, k=k, t=t):
                add(k, a, b, lambda v=t[a:b], kd=kind: self.ph(v, kd), 1)
            for m in JWT_RE.finditer(sv):
                shape(m.start(), m.end(), "jwt")
            for r in KEY_RES:
                for m in r.finditer(sv):
                    shape(m.start(), m.end(), "key")
            for r in KEY_PART_RES:
                for m in r.finditer(sv):
                    shape(m.start(1), m.end(1), "key")
            for m in BEARER_RE.finditer(layers.shape(k, tab_space=True)):
                shape(m.start(2), m.end(2), "auth")
            if "@" in sv:
                for a, b in email_spans(sv):
                    if not safe_email(sv[a:b]):
                        shape(a, b, "email")
            for m in CARD_RE.finditer(sv):
                if card_like(m.group(0)):
                    shape(m.start(), m.end(), "card")
            if personal:
                for m in PHONE_RE.finditer(sv):
                    shape(m.start(), m.end(), "phone")
                for m in INTL_PHONE_RE.finditer(sv):
                    if intl_phone(m.group(0)):
                        shape(m.start(), m.end(), "phone")
        if spans:  # no secret shapes inside inline images and fonts
            assets = _asset_ranges(text)
            if assets:
                spans = [sp for sp in spans if not (sp[3] == 1 and _inside(assets, sp[0], sp[1]))]
        return apply_spans(text, spans) if spans else (text, 0)

    @staticmethod
    def _link_value(t: str, p: int, vals) -> tuple[int, int, str] | None:
        """A hidden value at t[p:], however it's escaped from there on: (start, end, placeholder) relative to p."""
        c0 = t[p:p + 1]
        if c0 and c0 not in "%&\\" and not any(v[:1] == c0 or (v[:1] == " " and c0 == "+") for v, _ in vals):
            return None  # a plain first character decodes to itself: no hidden value starts here
        # an escaped character is at most ~10 raw characters per layer it's hidden under: a value can't reach past this
        longest = max(len(v) for v, _ in vals)
        cand = t[p:p + min(max(LINK_WINDOW, longest + 16), 16 + 12 * MAX_LAYERS * longest)]
        sub = Layers(cand) if has_escapes(cand) else None
        for j, st in enumerate(sub.texts if sub else [cand]):
            for v, ph in vals:
                seg = st[:len(v)]
                if not v or (seg != v and seg.replace("+", " ") != v):
                    continue
                nxt = first_char(st[len(v):])
                if nxt and (nxt.isalnum() or nxt == "_"):
                    continue  # a word character continues it: not this value
                a, b = sub.raw_span(j, 0, len(v)) if j else (0, len(v))
                return a, b, ph
        return None

    def scrub(self, text: str, personal: bool = True) -> str:
        """personal=False is for scripts and styles: secret-shaped and token-like values, emails and cards."""
        if not text:
            return text
        if self._link_re is not None or has_escapes(text):
            for _ in range(3):  # again while an overlap dropped a span: its value is found in what's left (R2)
                text, dropped = self._layered(text, personal)
                if not dropped:
                    break
        known = self._known if personal else self._known_tokens
        if known is not None:
            text = known.sub(self._sub_known, text)
        plus = self._plus if personal else self._plus_tokens
        if plus is not None:
            text = plus.sub(lambda m: self._plus_vals[m.group(1)], text)
        if personal and self._short is not None:
            text = self._short.sub(lambda m: self._all[m.group(1)], text)
        if self._num_secrets:
            text = _NUMBER_RE.sub(lambda m: self._num_secrets.get(_num_key(m.group(0)) or "", m.group(0)), text)
        text = JWT_RE.sub(lambda m: self.ph(m.group(0), "jwt"), text)
        for r in KEY_RES:
            text = r.sub(lambda m: self.ph(m.group(0), "key"), text)
        for r in KEY_PART_RES:
            text = r.sub(lambda m: m.group(0).replace(m.group(1), self.ph(m.group(1), "key")), text)
        text = BEARER_RE.sub(lambda m: f"{m.group(1)} {self.ph(m.group(2), 'auth')}", text)
        if "@" in text:  # one pass, left to right: linear, and numbered in reading order (third review pass #5, #6)
            out, pos = [], 0
            for a, b in email_spans(text):
                if not safe_email(text[a:b]):
                    out += [text[pos:a], self.ph(text[a:b], "email")]
                    pos = b
            text = "".join(out) + text[pos:] if out else text
        # number shapes aren't looked for inside inline images and fonts, on the raw text too (QA r11_24)
        assets = _asset_ranges(text)

        def shape(kind, ok=lambda s: True):
            return lambda m: m.group(0) if (assets and _inside(assets, m.start(), m.end())) or not ok(m.group(0)) \
                else self.ph(m.group(0), kind)
        text = CARD_RE.sub(shape("card", card_like), text)
        if personal:
            assets = _asset_ranges(text)
            text = PHONE_RE.sub(shape("phone"), text)
            assets = _asset_ranges(text)
            text = INTL_PHONE_RE.sub(shape("phone", intl_phone), text)
        return text

    def _keep_json(self, before: str, after: str) -> str:
        """A number replaced by a placeholder ({"otp": 472913}) would leave a bare word, which isn't JSON and breaks
        the page on replay (QA r5 item 9). If the body was JSON and isn't any more, quote the bare placeholders."""
        if before == after or not before.lstrip().startswith(("{", "[")):
            return after
        try:
            json.loads(after)
            return after
        except ValueError:
            pass
        try:
            obj = _loads_lit(before)
        except (ValueError, RecursionError):
            return after
        # Redact it value by value instead: each string scrubbed, a secret number replaced by its placeholder as a
        # string, every other number written as it was (QA r6 item 12: a placeholder inside a string too)
        try:
            fixed = _dumps_exact(self._scrub_json_values(obj))
            json.loads(fixed)
            return fixed
        except (ValueError, RecursionError):
            return after

    def _scrub_json_values(self, o):
        if isinstance(o, dict):
            return {self.scrub(k): self._scrub_json_values(v) for k, v in o.items()}
        if isinstance(o, list):
            return [self._scrub_json_values(v) for v in o]
        if isinstance(o, str):
            return self.scrub(o)
        if isinstance(o, _Num) and not isinstance(o, bool):
            return self.secrets.get(str(o), o)
        return o

    def _replace_exact(self, value: str, name: str | None = None) -> str:
        """A field's whole value. A 3-digit code only in a field of a credential name (`name` given, or the caller
        already checked it)."""
        if value in self.secrets:
            return self.secrets[value]
        if self.tiny and value.strip() in self.tiny and (name is None or self.secret_field(name)):
            return self.tiny[value.strip()]
        return value

    def _tiny_query_json(self, name: str, value: str) -> str:
        """GraphQL GET `variables`/`extensions`: a 3-digit code under a credential key in the JSON."""
        if not self.tiny or name not in ("variables", "extensions") or not value.lstrip().startswith("{"):
            return value
        try:
            obj = _loads_lit(value)
        except (ValueError, RecursionError):
            return value
        new = self._tiny_json(obj, name)
        return _dumps_exact(new) if new != obj else value

    def _tiny_html(self, text: str) -> str:
        """A 3-digit code in an HTML page's visible text (`code 731 accepted`): outside tags, comments, scripts and
        styles, and not part of a price, a size or a colour. One pass: each closing marker is searched once."""
        if not self.tiny or "<" not in text:
            return text
        rx = re.compile(r"(?<![\w.#$€£¥%,:/-])(" + "|".join(self.tiny) + r")(?![\w%]|[.,]\d)")
        out, pos, n = [], 0, len(text)
        while pos < n:
            lt = text.find("<", pos)
            if lt < 0:
                out.append(rx.sub(lambda x: self.tiny[x.group(1)], text[pos:]))
                break
            out.append(rx.sub(lambda x: self.tiny[x.group(1)], text[pos:lt]))
            head = text[lt:lt + 8].lower()
            if head.startswith("<!--"):
                end = text.find("-->", lt + 4)
                end = n if end < 0 else end + 3
            elif head.startswith(("<script", "<style")):
                close = (_SCRIPT_CLOSE if head.startswith("<script") else _STYLE_CLOSE).search(text, lt + 1)
                end = n if close is None else (text.find(">", close.end()) + 1 or n)
            else:
                end = text.find(">", lt + 1)
                end = n if end < 0 else end + 1
            out.append(text[lt:end])
            pos = end
        return "".join(out)

    def _scrub_tiny(self, text: str, mime: str) -> str:
        if "json" in mime or text.lstrip().startswith(("{", "[")):
            try:
                obj = _loads_lit(text)
            except (ValueError, RecursionError):
                return text
            new = self._tiny_json(obj)
            return _dumps_exact(new) if new != obj else text
        if "html" in mime or text.lstrip().startswith("<"):
            return self._tiny_html(text)
        return text

    def _tiny_json(self, obj, path: str = ""):
        """A 3-digit code under a credential key in a response's JSON (`{"card": {"cvc": 731}}`)."""
        if isinstance(obj, dict):
            return {k: self._tiny_json(v, f"{path}.{k}" if path else str(k)) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._tiny_json(v, path) for v in obj]
        if isinstance(obj, (str, _Num)) and not isinstance(obj, bool) and str(obj).strip() in self.tiny \
                and (self._resp_secret(path) or self.secret_field(path)):
            return self.tiny[str(obj).strip()]
        return obj

    def _scrub_url(self, url: str, request: bool = False) -> str:
        """request=True for a request's own URL: personal-named query values are hidden there (A1.7), in that
        URL only, and compared by keyed hash."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return self.scrub(url)
        if parts.path:
            segs = parts.path.split("/")
            parts = parts._replace(path="/".join(self.secrets.get(unquote(s), s) if s else s for s in segs))
        if parts.query:
            local: dict[str, str] = {}
            q = [(k, self._url_personal_value(local, k, v, request)
                  if self.personal_field(k) and not self.secret_field(k) and v not in self.secrets
                  else self._keep_json(v, self._tiny_query_json(k, self.scrub(self._replace_exact(v, k)))))
                 for k, v in parse_qsl(parts.query, keep_blank_values=True)]  # GraphQL variables stay JSON (N6)
            parts = parts._replace(query=urlencode(q, safe=":/@,"))
        if parts.fragment and "=" in parts.fragment:
            f = [(k, self._replace_exact(v, k)) for k, v in parse_qsl(parts.fragment, keep_blank_values=True)]
            parts = parts._replace(fragment=urlencode(f, safe=":/@,"))
        return self.scrub(urlunsplit(parts), personal=True)

    def _url_personal_value(self, local: dict, k: str, v: str, request: bool) -> str:
        """A personal-named query value: hidden in a request's own URL (A1.7), and wherever that URL travels on
        (Referer, Location, redirectURL), with the same placeholder (QA r4 item 3). In any other URL (a Referer to a
        page that isn't on the tape) a personal-named value is hidden too: nothing compares those."""
        if (k, v) in self.url_personal:
            return self.url_personal[(k, v)]
        if request:
            return self._body_value(local, k, v)
        if not v or harmless(v) or PLACEHOLDER_RE.fullmatch(v) or self.keep_field(k):
            return self.scrub(v)
        return self._body_value(local, k, v)

    def _scrub_cookie_header(self, value: str) -> str:
        out = []
        for part in value.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out.append(f"{k}={self.ph(v.strip(), 'cookie') if not harmless(v) else v}")
            else:
                out.append(part)
        return ";".join(out)

    def _scrub_set_cookie(self, value: str) -> str:
        first, _, rest = value.partition(";")
        if "=" in first:
            k, v = first.split("=", 1)
            first = f"{k}={self.ph(v.strip(), 'cookie') if not harmless(v) else v}"
        return first + (";" + rest if rest else "")

    def _scrub_headers(self, headers: list):
        for h in headers:
            n = h.get("name", "").lower()
            v = h.get("value", "")
            if n == "cookie":
                h["value"] = self._scrub_cookie_header(v)
            elif n == "set-cookie":
                h["value"] = self._scrub_set_cookie(v)
            elif self.sensitive_header(n):
                bm = BEARER_RE.match(v)
                h["value"] = f"{bm.group(1)} {self.ph(bm.group(2), 'auth')}" if bm else self.ph(v, "header") \
                    if not harmless(v) else v
            elif n in (":path", "referer", "location", "content-location"):
                h["value"] = self._scrub_url(v)
            else:
                h["value"] = self.scrub(v)

    def _body_value(self, local: dict, name: str, value):
        """An unclassified body value: a placeholder in this body only (compared by keyed hash)."""
        if value is None or isinstance(value, bool):
            return value
        s = str(value)
        if self.keep_field(name) or harmless(s) \
                or PLACEHOLDER_RE.fullmatch(s):
            return value
        if isinstance(value, (int, float, Decimal)) and len(s) <= 4:
            return value  # small numbers: quantities, page numbers
        if s in self.secrets:
            return self.secrets[s]
        if s not in local:
            local[s] = self._new("field")
        return local[s]

    def _scrub_post(self, post: dict):
        mime = (post.get("mimeType") or "").lower()
        local: dict[str, str] = {}
        if "params" in post:
            for p in post["params"]:
                if "value" in p:
                    p["value"] = self._replace_exact(p["value"]) if self.secret_field(p.get("name", "")) else \
                        self._body_value(local, p.get("name", ""), p["value"])
        text = post.get("text")
        if text is None or post.get("_encoding") == "base64":
            return
        stripped = text.strip()
        if is_multipart(text, mime):
            mp = parse_multipart(text, post.get("mimeType") or "")  # the boundary is case-sensitive
            if mp:
                boundary, parts = mp
                for part in parts:
                    if part.filename is None:  # file contents are kept as recorded (the README says so)
                        part.value = self._replace_exact(part.value) if self.secret_field(part.name) else \
                            self._body_value(local, part.name, part.value)
                    part.head = self.scrub(part.head)  # a file name can be personal too
                newline = "\r\n" if "\r\n" in text else "\n"
                post["text"] = build_multipart(boundary, parts, newline)
                return
        if "json" in mime or stripped.startswith(("{", "[")):
            try:
                obj = _loads_lit(text)  # numbers stay as written (QA r5 item 15, r7 item 9)
                post["text"] = self.scrub(_dumps_exact(self._replace_json(obj, local)))
                return
            except (ValueError, RecursionError):  # nested thousands deep: redacted as text (QA r7 item 12)
                pass
        if "x-www-form-urlencoded" in mime or ("=" in text and not stripped.startswith("<")):
            q = [(k, self._replace_exact(v) if self.secret_field(k) else self._body_value(local, k, v))
                 for k, v in parse_qsl(text, keep_blank_values=True)]
            post["text"] = self.scrub(urlencode(q))
            return
        post["text"] = self.scrub(text)

    def _replace_json(self, obj, local: dict, path: str = ""):
        if isinstance(obj, dict):
            if path == "" and isinstance(obj.get("query"), str):  # a GraphQL document is code: secrets only
                out = {k: self._replace_json(v, local, k) for k, v in obj.items() if k != "query"}
                return {"query": self.scrub(obj["query"]), **out}
            return {k: self._replace_json(v, local, f"{path}[{json.dumps(k, ensure_ascii=False)}]"
                                          if re.search(r"[.\[\]]", k) or not k else (f"{path}.{k}" if path else k))
                    for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._replace_json(v, local, path) for v in obj]
        if isinstance(obj, (str, int, float, Decimal)) and not isinstance(obj, bool):
            s = str(obj)
            if s in self.secrets:
                return self.secrets[s]
            if s.strip() in self.tiny and self.secret_field(path):
                return self.tiny[s.strip()]
            return self._body_value(local, path, obj)
        return obj

    def scrub_entry(self, e: dict):
        req, resp = e.get("request", {}), e.get("response", {})
        req["url"] = self._scrub_url(req.get("url", ""), request=True)
        if "queryString" in req:
            req["queryString"] = [{"name": k, "value": v} for k, v in parse_qsl(urlsplit(req["url"]).query,
                                                                               keep_blank_values=True)]
        self._scrub_headers(req.get("headers", []))
        self._scrub_headers(resp.get("headers", []))
        for c in req.get("cookies", []) + resp.get("cookies", []):
            if "value" in c and not harmless(str(c["value"])):
                c["value"] = self.ph(str(c["value"]), "cookie")
        if req.get("postData"):
            self._scrub_post(req["postData"])
        if resp.get("redirectURL"):
            resp["redirectURL"] = self._scrub_url(resp["redirectURL"])
        content = resp.get("content", {})
        mime = (content.get("mimeType") or "").lower()
        if content.get("text") and not any(b in mime for b in BINARY_MIME):
            personal = not any(s in mime for s in SCRIPT_MIME)
            if content.get("encoding") == "base64":
                try:
                    raw = base64.b64decode(content["text"]).decode("utf-8")
                    new = self._keep_json(raw, self.scrub(raw, personal=personal))
                    if new != raw:
                        content["text"] = base64.b64encode(new.encode("utf-8")).decode("ascii")
                except (ValueError, UnicodeDecodeError):
                    pass
            else:
                content["text"] = self._keep_json(content["text"], self.scrub(content["text"], personal=personal))
                if self.tiny and personal:
                    content["text"] = self._scrub_tiny(content["text"], mime)
            if content.get("encoding") != "base64":
                content["size"] = len(content["text"].encode("utf-8"))
        for m in e.get("_webSocketMessages", []) or []:
            if isinstance(m.get("data"), str):
                m["data"] = self.scrub(m["data"])
        for k in ("_initiatorUrl", "_initiator"):
            if isinstance(e.get(k), str) and "://" in e[k]:
                e[k] = self._scrub_url(e[k])

    # ---- entry point -----------------------------------------------------------
    def redact_har(self, har: dict, extra_urls: Iterable[str] = ()) -> dict:
        """extra_urls: URLs kept outside the HAR (the sidecar's start_url). They are redacted like a request's own
        URL, into self.extra_scrubbed (QA r5 item 3)."""
        extra_urls = [u for u in extra_urls if u]
        entries = har["log"]["entries"]
        if har["log"].get("_trumanflowRedacted"):
            for m in re.finditer(r"tfredacted-([a-z]+)-(\d+)", json.dumps(har)):
                self._base[m.group(1)] = max(self._base.get(m.group(1), 0), int(m.group(2)))
        # On the raw values, before anything is replaced: generated values, and keyed hashes of the rest.
        self.hashed = annotate(har, self.key, self.hash_secrets)
        from .diff import mark_chains  # A5.1: typing steps from the raw values, before placeholders hide them
        if not har["log"].get("_trumanflowRedacted"):  # A6.5c: never from placeholders; a second pass keeps the marks
            mark_chains(entries)
        for e in entries:
            self.collect_entry(e)
        for u in extra_urls:
            self._collect_url_deep(u)
        # A path segment equal to a secret found anywhere (`?token=X` on the login, then `/users/X/profile`) is
        # rewritten to that secret's placeholder: give it a keyed hash too, so it's compared (QA r7 item 1)
        for e in entries:
            segs = (urlsplit(e.get("request", {}).get("url", "")).path or "/").split("/")
            done = ((e.get("_tfValues") or {}).get("path") or {})
            for i, s in enumerate(segs):
                if s and str(i) not in done and unquote(s) in self.secrets and not PLACEHOLDER_RE.fullmatch(unquote(s)):
                    self._path_secret(e, i, unquote(s))
        # Never treat a host name as a secret: replacing it would break every URL on the tape.
        hosts = set()
        for e in entries:
            netloc = urlsplit(e.get("request", {}).get("url", "")).netloc
            hosts |= {netloc, netloc.split(":")[0], f"https://{netloc}", f"http://{netloc}"}
        for h in hosts:
            self.secrets.pop(h, None)
        for v in self.kept_values:  # --keep-field wins: that value stays readable everywhere
            p = self.secrets.pop(v, None)
            if p:  # and the summary doesn't count it as redacted
                kind = p.split("-")[1]
                self.counts[kind] -= 1
                if not self.counts[kind]:
                    del self.counts[kind]
        self._compile()
        before = [(e, (urlsplit(e.get("request", {}).get("url", "")).path or "/").split("/")) for e in entries]
        for e in entries:
            self.scrub_entry(e)
        self._hash_hidden_path_parts(before)
        for p in har["log"].get("pages", []):
            if isinstance(p.get("title"), str):
                p["title"] = self._scrub_url(p["title"])
        har["log"]["_trumanflowRedacted"] = True
        self.extra_scrubbed = [self._scrub_url(u, request=True) for u in extra_urls]
        return har

    def _hash_hidden_path_parts(self, before):
        """A path segment the redaction rewrote in part (`/users/<email>/delete`, `/v1/<card>.json`) gets a keyed hash
        of what it was, so the agent's segment is compared, not skipped (QA r11_05). As for a whole segment (QA r7
        item 1), every value in a path is hashed, credentials included: a path names what a request acts on."""
        if self.key is None:
            return
        inv = {ph: v for v, ph in self.secrets.items()}
        inv.update({ph: v for (_k, v), ph in self.url_personal.items()})
        unit = re.compile(r"tfredacted-[a-z]+-\d+(?:@redacted\.invalid)?")
        for e, old in before:
            new = (urlsplit(e.get("request", {}).get("url", "")).path or "/").split("/")
            done = (e.get("_tfValues") or {}).get("path") or {}
            if len(new) != len(old):
                # a hidden value that held a `/` joined segments: each rewritten segment's original is rebuilt from
                # its placeholders' values, so a fresh tape isn't read as edited (r13 review)
                for i, n in enumerate(new):
                    if str(i) in done or not PLACEHOLDER_RE.search(n):
                        continue
                    if all(m.group(0) in inv for m in unit.finditer(n)):
                        orig = unit.sub(lambda m: inv[m.group(0)], n)
                        e.setdefault("_tfValues", {}).setdefault("path", {})[str(i)] = keyed_hash(self.key, unquote(orig))
                continue
            for i, (o, n) in enumerate(zip(old, new)):
                if o == n or str(i) in done or not PLACEHOLDER_RE.search(n) or PLACEHOLDER_RE.search(o):
                    continue
                e.setdefault("_tfValues", {}).setdefault("path", {})[str(i)] = keyed_hash(self.key, unquote(o))

    def summary(self) -> dict:
        return dict(sorted(self.counts.items()))


def redact_har(har: dict, keep_fields: Iterable[str] = (), keep_headers: Iterable[str] = (), key: bytes | None = None,
               hash_secrets: bool = False, redact_fields: Iterable[str] = ()) -> tuple[dict, dict]:
    r = Redactor(keep_fields, keep_headers, key=key, hash_secrets=hash_secrets, redact_fields=redact_fields)
    r.redact_har(har)
    return har, r.summary()


def inline_attachments(har: dict, base_dir: str) -> int:
    """Playwright's recordHar with content: "attach" keeps bodies in side files. Inline them, so they are redacted
    with the rest and the redacted tape is one self-contained file."""
    n = 0
    for e in har["log"]["entries"]:
        c = (e.get("response") or {}).get("content") or {}
        f = c.get("_file")
        if not f:
            continue
        p = inside(base_dir, f)  # only a file beside the HAR: never /etc/hosts or ../secrets
        if p is None:
            continue
        try:
            with open(p, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        try:
            c["text"] = data.decode("utf-8")
            c.pop("encoding", None)
        except UnicodeDecodeError:
            c["text"], c["encoding"] = base64.b64encode(data).decode("ascii"), "base64"
        c["size"] = len(data)
        del c["_file"]
        n += 1
    return n
