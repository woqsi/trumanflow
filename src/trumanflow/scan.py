"""`trumanflow scan`: a second, independent look for anything that still looks secret or personal.

It deliberately shares nothing with redaction (no patterns, no name lists), so a gap in one isn't a gap in the
other. It never prints the values it finds, only where they are and how long.

| Detector | Severity |
|---|---|
| A key shape (cloud, payment, chat, code-hosting, AI providers ...) or a PEM private key | high |
| A secret-named value that isn't a placeholder (JSON key, HTML attribute or input, header, cookie, GraphQL | high |
| argument, query or form field) | |
| A high-entropy string (20+ characters, 3.5+ bits per character) in a header, URL path, fragment, query or body | medium |
| An email address, a Luhn-valid card number with any separators, a US SSN shape | medium |
| A phone number | low |
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

from .values import describes_secret, nested_match

SEVERITIES = ("low", "medium", "high")
_PH = re.compile(r"tfredacted-[a-z]+-\d+")

KEY_SHAPES = {
    "openai-key": r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}",
    "anthropic-key": r"\bsk-ant-[A-Za-z0-9_-]{20,}",
    "aws-key-id": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "aws-secret-key": r"(?<![A-Za-z0-9/+=])(?=[A-Za-z0-9/+]*[/+])(?=[A-Za-z0-9/+]*[a-z])(?=[A-Za-z0-9/+]*[A-Z])"
                      r"(?=[A-Za-z0-9/+]*\d)[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])",
    "github-token": r"\bgh[pousr]_[A-Za-z0-9]{30,}",
    "github-pat": r"\bgithub_pat_[A-Za-z0-9_]{30,}",
    "gitlab-token": r"\bglpat-[A-Za-z0-9_-]{20,}",
    "slack-token": r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
    "slack-webhook": r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
    "google-key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "google-oauth": r"\bya29\.[0-9A-Za-z_-]{20,}",
    "stripe-key": r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",
    "stripe-webhook": r"\bwhsec_[A-Za-z0-9+/=]{24,}",
    "huggingface": r"\bhf_[A-Za-z0-9]{30,}",
    "npm-token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "sendgrid": r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
    "twilio": r"\b(?:SK|AC)[0-9a-f]{32}\b",
    "azure-account-key": r"(?i)AccountKey=[A-Za-z0-9+/=]{20,}",
    "pem-private-key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "der-private-key": r"\bMII[A-Za-z0-9+/]{40,}={0,2}",
    "jwt": r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    "url-password": r"(?<![A-Za-z0-9+.-])[A-Za-z0-9+.-]+://[^:/\s@\"']+:[^@/\s\"']{4,}@",  # scheme from its run start
    "bearer": r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}",
}
_KEYS = [(k, re.compile(v)) for k, v in KEY_SHAPES.items()]
_SECRET_NAME = re.compile(r"(device[\s_.-]?code|user[\s_.-]?code|passw|pass[\s_.-]word|passcode|passphrase|pwd|secret|"
                          r"token|api[\s_.-]?key|apikey|access[\s_.-]?key|private[\s_.-]?key|session|csrf|xsrf|"
                          r"credential|otp|ssn|cvv|cvc|card[\s_.-]?num|signature|refresh|"
                          r"contraseña|contrasena|clave|passwort|senha|токен|пароль|密码|パスワード)", re.I)


_SCRIPT_OPEN = re.compile(r"<script\b", re.I)
_SCRIPT_CLOSE = re.compile(r"</script", re.I)
_JSON_TYPE = re.compile(r"type\s*=\s*[\"']?application/(?:ld\+)?json\b", re.I)
_TEXTAREA = re.compile(r"<textarea\b([^<>]{0,500})>([^<]{4,2000})</textarea", re.I)


def _nested_secret(name: str) -> bool:
    """Nesting read as redaction reads it (`values.nested_match`: the last part, a two-word name split as nesting, or
    the direct parent), with the scan's own name test, so the scan stays an independent look at names."""
    return nested_match(name, _secret_name)


def _secret_name(name: str) -> bool:
    """A credential-looking name. `auth` only as a whole word, so `author` and `authorSlug` aren't. A name that only
    describes a secret (`password_hint`, `session_timeout`) isn't one."""
    if not name or describes_secret(name):
        return False
    name = re.sub(r"tokens?[_-]?(?:type|count)s?", "", name, flags=re.I)  # token_type, token_count
    if not name:
        return False
    words = re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name).lower())
    return bool(_SECRET_NAME.search(name)) or any(w in ("auth", "authorization") for w in words)
_NOT_SECRET_HEADERS = {"sec-websocket-key", "sec-websocket-accept", "keep-alive", "cache-control", "content-type",
                       "access-control-allow-headers", "access-control-request-headers", "vary",
                       # Chrome's own request headers to Google hosts: browser attestation, not a site secret
                       "x-browser-validation", "x-client-data", "x-browser-channel", "x-browser-year",
                       "x-browser-copyright"}
# Linear-time patterns (QA r10_38: a 0.9 MB page of one letter took minutes): each name or local part is matched from
# the start of its run, never retried at every position inside it. Kept here rather than shared with redact.py, so the
# scan stays an independent second look.
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b")
_EMAIL_LOCAL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")
_TAG = re.compile(r"<[A-Za-z][^<>]*>")
_ATTR = re.compile(r"""(?<![\w:.-])([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_LITERAL = re.compile(r"""["']?(?<![\w$-])([\w$-]+)["']?\s*[:=]\s*(["'])([^"'\\\n]{4,300})\2""")
_NAME_START = re.compile(r"[^\W\d]|\$")  # any letter: `пароль:` is a name too
_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})  # dots IDNA reads as `.`
_GQL = re.compile(r'(?<!\w)(\w+)\s*:\s*"((?:[^"\\]|\\.)*)"')


# a path or query word kept in a location: short, and lowercase after its first letter, so a token (QwErTy...,
# a long lowercase run) is never one (QA r11_06)
_PLAIN_SEGMENT = re.compile(r"[A-Za-z][a-z_-]{0,14}(?:\.(?:html?|json|js|css|php|xml|txt|png|jpe?g|svg|ico))?"
                            r"|v\d{1,2}|\d{1,3}")
_NAME_PART = re.compile(r"[A-Za-z_$][\w$-]{0,47}")


def _plain_name(part: str) -> bool:
    """A field, header or attribute name to print: a name, not shaped like a value. Up to two digits
    (`password2`, `oauth2_token`); words joined by `-` or `_` any length up to 48 (`X-Amz-Security-Token`); a run
    without separators only up to 23 characters and not mostly capitals (`QwErTyUiOp…` is a token)."""
    if not _NAME_PART.fullmatch(part) or sum(c.isdigit() for c in part) > 2:
        return False
    for run in re.split(r"[-_$]", part):
        letters = [c for c in run if c.isalpha()]
        if len(run) > 23 or (len(run) >= 10 and sum(c.isupper() for c in letters) * 3 > len(letters)):
            return False
    return True


def _nm(name: str) -> str:
    """A name as printed in a location: itself, or `…` when it looks like a value."""
    return name if _plain_name(name) else "…"


def _mask_where(where: str, value: str) -> str:
    """Every location printed: URLs are already masked; names that look like values (a key that is an email or a
    token) and the found value itself, in any case, become `…` (r11 Fable, class 4)."""
    out = []
    for tok in where.split(" "):
        tok = _EMAIL.sub("…", tok.replace("\uff20", "@"))  # a full-width ＠ is an @ (r11 Fable)
        # every token, URLs included (a JSON key can be one): each name-like part kept, anything else `…`
        tok = re.sub(r"[^./\[\]\":?&=#]+", lambda m: m.group(0) if _plain_name(m.group(0)) or m.group(0) in (
            "…", "https", "http", "wss", "ws") or re.fullmatch(r"v\d{1,2}|\d{1,3}", m.group(0)) else "…", tok)
        out.append(tok)
    where = " ".join(out)
    if len(value) >= 3:  # the value, in any case, alone or inside a word
        where = re.sub(r"[^\s./?&=#]*" + re.escape(value) + r"[^\s./?&=#]*", "…", where, flags=re.I)
    return where


def _location(url: str) -> str:
    """A URL for a finding's location that holds none of its values (N13, Fable review): the host without any
    user:password, plain path words kept and every other segment `…`, and the query's names with `…` for each value."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if p.port:
            host += f":{p.port}"
        segs = [s if not s or _PLAIN_SEGMENT.fullmatch(s) else "…" for s in (p.path or "/").split("/")]  # raw: no %
        names = [k for k, _ in parse_qsl(p.query, keep_blank_values=True)]
        q = "&".join(f"{k if _PLAIN_SEGMENT.fullmatch(k) else '…'}=…" for k in names)
        return f"{p.scheme}://{host}{'/'.join(segs)}" + (f"?{q}" if q else "")
    except ValueError:
        return "(a URL)"


def _emails(text: str):
    """Email addresses, each widened left over its whole local part and starting at a word character."""
    orig, text = text, text.translate(_DOTS)
    prev = pos = 0
    while (m := _EMAIL.search(text, pos)) is not None:
        a, at = m.start(), text.index("@", m.start())
        while a > prev and text[a - 1] in _EMAIL_LOCAL:
            a -= 1
        while a < at and not (text[a].isalnum() or text[a] == "_"):
            a += 1
        if a < at:
            prev = pos = m.end()
            yield orig[a:m.end()]
        else:
            pos = at + 1
_SAFE_EMAIL = ("example.com", "example.org", "example.net", "redacted.invalid", "w3.org", "sentry.io")
_CARD = re.compile(r"(?<![\d.-])(?:\d[ .-]{0,3}){12,18}\d(?!\d)")
_SSN = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])")
_PHONE = re.compile(r"(?<![\w.+])(\+\d{1,3}[\s.-]?)?(\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?![\w-]|\.\d)")
_INTL_PHONE = re.compile(r"(?<![\w+])\+\d{1,3}(?:[\s.-]?\(?\d{1,5}\)?){2,5}(?![\w])")
_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")  # "=" only as base64 padding, so key=value isn't one token
_HASHY = re.compile(r"(?:[0-9a-f]{20,}|[0-9A-F]{20,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{12})")
_SKIP_CONTEXT = re.compile(r"(integrity|nonce|etag|sha\d+-|base64,|data:|\bhash\b|\bsrcset\b)\W*$", re.I)
_ASSET = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|map|avif)(\?|$)", re.I)
_SKIP_BODY_MIME = ("javascript", "ecmascript", "css", "font", "image/", "audio/", "video/", "wasm", "octet-stream")
_CODE_SEGMENTS = {"reset", "verify", "confirm", "magic", "activate", "invite", "token", "auth"}
_HARMLESS = {"true", "false", "on", "off", "yes", "no", "null", "none"}


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def _luhn(s: str) -> bool:
    if s.count(".") == 1 and not re.search(r"[ -]", s):
        return False  # a decimal number (0.4763532086...), not a card
    d = [int(c) for c in s if c.isdigit()]
    if s.isdigit() and not 15 <= len(d) <= 16:
        return False
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def _real(v) -> bool:
    """A value worth reporting: not empty, not a placeholder, not a small number or a flag."""
    if v is None:
        return False
    s = str(v).strip()
    return bool(s) and not _PH.search(s) and s.lower() not in _HARMLESS and not re.fullmatch(r"\d{1,3}", s)


def _high_entropy(tok: str) -> bool:
    tok = tok.rstrip("=")
    if len(tok) < 20 or _PH.search(tok) or _HASHY.fullmatch(tok) or not re.search(r"\d", tok):
        return False  # random tokens of 20+ characters almost always hold a digit; words and CamelCase don't
    if tok == tok.lower() and len(re.findall(r"[-_]", tok)) >= 2:
        return False  # a URL slug: its-only-the-himalayas_981
    classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    return classes >= 2 and entropy(tok) >= 3.5


class Scanner:
    def __init__(self, keep_fields=(), allow: str | None = None):
        self.keep = set(keep_fields) | {"operationName", "_method", "utf8", "commit", "submit", "action", "format",
                                        "lang", "locale", "page", "per_page", "page_size", "limit", "offset", "sort",
                                        "order", "direction"}
        self.allow = re.compile(allow) if allow else None
        self.findings: list[dict] = []
        self.kept: set[str] = set()  # values of keep-fields in the current entry

    def _keep_values(self, pairs):
        for k, v in pairs:
            if k in self.keep and v:
                self.kept.add(v)

    def add(self, sev: str, kind: str, where: str, value: str):
        if self.allow and (self.allow.search(value) or self.allow.search(where)):
            return
        if value in self.kept:
            return
        where = _mask_where(where, value)  # on every output channel: no value, and no name that is one
        self.findings.append({"severity": sev, "kind": kind, "where": where, "value": f"({len(value)} chars)"})

    # ---- detectors ----------------------------------------------------------------------------------------------
    def text(self, text: str, where: str, entropy_too: bool = True, personal: bool = True):
        if not text:
            return
        for kind, r in _KEYS:
            for m in r.finditer(text):
                if not _PH.search(m.group(0)):
                    self.add("high", kind, where, m.group(0))
        for addr in _emails(text):
            dom = addr.rsplit("@", 1)[-1].lower().rstrip(".")
            if not any(dom == d or dom.endswith("." + d) for d in _SAFE_EMAIL):  # not datasentry.io (QA r10_61)
                self.add("medium", "email", where, addr)
        for m in _CARD.finditer(text):
            if _luhn(m.group(0)):
                self.add("medium", "card-number", where, m.group(0))
        if personal:
            for m in _SSN.finditer(text):
                self.add("medium", "ssn", where, m.group(0))
            for m in _PHONE.finditer(text):
                self.add("low", "phone", where, m.group(0))
            for m in _INTL_PHONE.finditer(text):
                if 8 <= sum(c.isdigit() for c in m.group(0)) <= 15:
                    self.add("low", "phone", where, m.group(0))
        if entropy_too:
            for m in _TOKEN.finditer(text):
                tok = m.group(0)
                if _SKIP_CONTEXT.search(text[max(0, m.start() - 24):m.start()]):
                    continue
                parts = tok.split("/") if "/" in tok and not re.search(r"[+=]", tok) else [tok]
                for p in parts:
                    if _high_entropy(p) and not any(r.search(p) for _, r in _KEYS):
                        self.add("medium", "high-entropy", where, p)

    def named(self, name: str, value, where: str):
        """A secret-named field, header, key or attribute holding a real value."""
        if name in self.keep or name.rsplit(".", 1)[-1] in self.keep or not _nested_secret(name):
            return
        num = isinstance(value, (int, float)) and not isinstance(value, bool) or \
            (isinstance(value, str) and value.strip().isdigit())
        if num and re.search(r"tokens$", name, re.I):
            return  # prompt_tokens: 1234 is a count
        if _real(value):
            self.add("high", "secret-named", where, str(value))

    def json_obj(self, obj, where: str, path: str = "", shown: str = ""):
        # `shown` is the path as printed: each key that looks like a value (an email, a token) is `…` (r11 Fable)
        if isinstance(obj, dict):
            for k, v in obj.items():
                k = str(k)
                self.json_obj(v, where, f"{path}.{k}" if path else k, f"{shown}.{_nm(k)}" if shown else _nm(k))
        elif isinstance(obj, list):
            for v in obj:
                self.json_obj(v, where, path, shown)
        elif isinstance(obj, str) or (isinstance(obj, (int, float)) and not isinstance(obj, bool)):
            # the whole path: a value under `password` (`{"password": {"new": …}}`) is a credential (QA r14_01)
            self.named(path, obj, f"{where} key {shown}")

    def html(self, text: str, where: str):
        # JSON in the page (Next.js `__NEXT_DATA__`, JSON-LD) and a named textarea's text (QA r15_37). Its own readers,
        # so the scan stays an independent look: an opening tag's `>` and its `</script` are each found once.
        pos = 0
        while (m := _SCRIPT_OPEN.search(text, pos)) is not None:
            gt = text.find(">", m.end())
            close = _SCRIPT_CLOSE.search(text, gt + 1) if gt >= 0 else None
            if close is None:
                break
            if _JSON_TYPE.search(text, m.end(), gt):
                try:
                    self.json_obj(json.loads(text[gt + 1:close.start()]), f"{where} script")
                except (ValueError, RecursionError):
                    pass
            pos = close.end()
        for m in _TEXTAREA.finditer(text):
            n = re.search(r"""\bname\s*=\s*["']?([^"'\s>]+)""", m.group(1), re.I)
            if n:
                self.named(n.group(1), m.group(2).strip(), f"{where} textarea {_nm(n.group(1))}")
        for tag in _TAG.finditer(text):
            attrs = {a.group(1).lower(): a.group(2) if a.group(2) is not None else a.group(3)
                     for a in _ATTR.finditer(tag.group(0))}
            named = attrs.get("name") or attrs.get("id") or ""
            for a, v in attrs.items():
                if a.startswith("data-"):
                    self.named(a, v, f"{where} attribute {_nm(a)}")
                elif a in ("value", "content") and named:
                    self.named(named, v, f"{where} attribute {_nm(named)}")
        pos = 0
        while (m := _LITERAL.search(text, pos)) is not None:
            s = _NAME_START.search(m.group(1))
            if s is None:  # a name with no letter isn't one: look again inside its "value"
                pos = m.start(3)
                continue
            name = m.group(1)[s.start():]
            self.named(name, m.group(3), f"{where} literal {_nm(name)}")
            pos = m.end()

    def graphql(self, text: str, where: str):
        for m in _GQL.finditer(text or ""):
            self.named(m.group(1), m.group(2), f"{where} graphql argument {_nm(m.group(1))}")

    def pairs(self, pairs, where: str):
        for k, v in pairs:
            self.named(k, v, f"{where} {_nm(k)}")
            if k in ("variables", "extensions") and v.strip().startswith("{"):
                try:
                    self.json_obj(json.loads(v), f"{where} {_nm(k)}")
                except (ValueError, RecursionError):  # a body nested thousands deep is text (QA r7 item 12)
                    pass
            if k == "query":
                self.graphql(v, where)

    # ---- one entry ------------------------------------------------------------------------------------------------
    def entry(self, e: dict):
        req, resp = e.get("request") or {}, e.get("response") or {}
        url = req.get("url", "")
        at = f"{req.get('method', '')} {_location(url)[:90]}"
        p = urlsplit(url)
        self.kept = set()
        self._keep_values(parse_qsl(p.query, keep_blank_values=True))
        post0 = req.get("postData") or {}
        if post0.get("text") and "=" in post0["text"] and not post0["text"].lstrip().startswith(("{", "[")):
            self._keep_values(parse_qsl(post0["text"], keep_blank_values=True))
        self._keep_values((x.get("name", ""), x.get("value", "")) for x in post0.get("params") or [])
        asset = bool(_ASSET.search(p.path)) or e.get("_resourceType") in ("Script", "Stylesheet", "Font", "Image", "Media")
        self.text(unquote(p.path), f"request.url path {at}", entropy_too=not asset)
        segs = (p.path or "/").split("/")
        for prev, seg in zip(segs, segs[1:]):  # a one-time code after /verify/, /reset/ ... (A3.1)
            if prev.lower() in _CODE_SEGMENTS and re.fullmatch(r"\d{6,}", unquote(seg)):
                self.add("medium", "path-code", f"request.url path {at}", unquote(seg))
        q = parse_qsl(p.query, keep_blank_values=True)
        self.pairs(q, f"request.url query {at}")
        for _, v in q:
            self.text(v, f"request.url query {at}")
        # the HAR's own queryString array, which a HAR from elsewhere can fill differently from the URL (AC 34)
        qs = [(x.get("name", ""), str(x.get("value", ""))) for x in req.get("queryString") or [] if isinstance(x, dict)]
        qs = [x for x in qs if x not in q]
        self.pairs(qs, f"request.queryString {at}")
        for _, v in qs:
            self.text(v, f"request.queryString {at}")
        if p.fragment:
            self.pairs(parse_qsl(p.fragment, keep_blank_values=True), f"request.url fragment {at}")
            self.text(p.fragment, f"request.url fragment {at}")
        for side, hs in (("request", req.get("headers") or []), ("response", resp.get("headers") or [])):
            for h in hs:
                n, v = h.get("name", ""), h.get("value", "")
                ln = n.lower()
                if ln.startswith(":") or ln in _NOT_SECRET_HEADERS:
                    continue
                where = f"{side}.header {_nm(n)} {at}"
                if ln in ("cookie", "set-cookie"):
                    part = v.split(";")[0] if ln == "set-cookie" else v
                    for kv in part.split(";"):
                        if "=" in kv and _real(kv.split("=", 1)[1]):
                            self.add("high", "cookie", where, kv.split("=", 1)[1].strip())
                    continue
                if ln in ("authorization", "proxy-authorization") or _secret_name(n) or "key" in ln.split("-"):
                    value = v.split(" ", 1)[1] if ln.endswith("authorization") and " " in v else v
                    if _real(value):
                        self.add("high", "secret-named", where, value)
                    continue
                self.text(v, where, entropy_too=ln not in ("etag", "link", "content-security-policy", "report-to",
                                                          "nel", "reporting-endpoints", "server-timing", "x-request-id"))
        for side, cs in (("request", req.get("cookies") or []), ("response", resp.get("cookies") or [])):
            for c in cs:
                if _real(c.get("value")):
                    self.add("high", "cookie", f"{side}.cookies {_nm(str(c.get('name')))} {at}", str(c["value"]))
        post = req.get("postData") or {}
        for prm in post.get("params") or []:
            self.named(prm.get("name", ""), prm.get("value"),
                       f"request.postData.params {_nm(str(prm.get('name')))} {at}")
            self.text(str(prm.get("value") or ""), f"request.postData.params {at}")
        if post.get("text") and post.get("_encoding") != "base64":
            t = post["text"]
            where = f"request.postData {at}"
            parsed = False
            if t.strip().startswith(("{", "[")):
                try:
                    obj = json.loads(t)
                    self.json_obj(obj, where)
                    if isinstance(obj, dict) and isinstance(obj.get("query"), str):
                        self.graphql(obj["query"], where)
                    parsed = True
                except (ValueError, RecursionError):  # a body nested thousands deep is text (QA r7 item 12)
                    pass
            if not parsed and "=" in t and "Content-Disposition" not in t:
                self.pairs(parse_qsl(t, keep_blank_values=True), where)
            if "Content-Disposition" in t:
                for m in re.finditer(r'name="([^"]*)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)\r?\n--', t, re.S):
                    self.named(m.group(1), m.group(2), f"{where} part {_nm(m.group(1))}")
            self.text(t, where)
        c = resp.get("content") or {}
        text, mime = c.get("text"), (c.get("mimeType") or "").lower()
        if text and not any(s in mime for s in ("font", "image/", "audio/", "video/", "wasm", "octet-stream")):
            if c.get("encoding") == "base64":
                try:
                    text = base64.b64decode(text).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    text = None
            if text:
                where = f"response.content {_location(url)[:90]}"
                script = any(s in mime for s in _SKIP_BODY_MIME) or asset
                if "json" in mime:
                    try:
                        self.json_obj(json.loads(text), where)
                    except (ValueError, RecursionError):  # a body nested thousands deep is text (QA r7 item 12)
                        pass
                if "html" in mime or "javascript" in mime or text.lstrip().startswith("<"):
                    self.html(text, where)
                self.text(text, where, entropy_too=not script, personal=not script)
        for m in e.get("_webSocketMessages") or []:
            if isinstance(m.get("data"), str):
                self.text(m["data"], f"websocket {_location(url)[:90]}")
                if m["data"].lstrip().startswith("{"):
                    try:
                        self.json_obj(json.loads(m["data"]), f"websocket {_location(url)[:90]}")
                    except (ValueError, RecursionError):  # a body nested thousands deep is text (QA r7 item 12)
                        pass


def scan_har(har: dict, keep_fields=(), allow: str | None = None, min_severity: str = "low") -> list[dict]:
    s = Scanner(keep_fields, allow)
    for e in har["log"]["entries"]:
        s.entry(e)
    floor = SEVERITIES.index(min_severity)
    seen, out = set(), []
    for f in s.findings:
        k = (f["severity"], f["kind"], f["where"], f["value"])
        if k not in seen and SEVERITIES.index(f["severity"]) >= floor:
            seen.add(k)
            out.append(f)
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda f: order[f["severity"]])


def counts(findings: list[dict]) -> dict:
    c = Counter(f["severity"] for f in findings)
    return {"high": c["high"], "medium": c["medium"], "low": c["low"]}


def format_findings(findings: list[dict], show: int = 50) -> str:
    if not findings:
        return ("scan: nothing found at this severity (a second, independent look; it can't prove a tape is clean: "
                "read it before sharing)")
    c = counts(findings)
    lines = [f"scan: {len(findings)} finding(s): {c['high']} high, {c['medium']} medium, {c['low']} low"]
    for f in findings[:show]:
        lines.append(f"  {f['severity']:6s} {f['kind']:16s} {f['value']:12s} {f['where']}")
    if len(findings) > show:
        lines.append(f"  … and {len(findings) - show} more")
    return "\n".join(lines)
