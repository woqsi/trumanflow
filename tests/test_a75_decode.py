"""A7.5 B (woqsi/ops#55, 9 Dec): one decode-then-match engine. A hidden value is found however the text escapes it
(percent in any case and depth, entities with or without `;`, JS and JSON escapes, + for space), a URL-hidden value
ends wherever a word character doesn't continue it, and printed URLs follow nested URLs as deep as the tape does.
Fable review bugs 7, 8 and 10. No Chrome."""

import re
from urllib.parse import quote

import pytest
from helpers import entry, har
from test_pass_rule import B, at, get

from trumanflow.cli import safe_start_url, safe_url
from trumanflow.decode import Layers, apply, first_char
from trumanflow.redact import redact_har

TOK = "Ab+cD/eF=gH1jK2"  # made up
ENC = quote(TOK, safe="")


def _page_after(first, page):
    h, _ = redact_har(har(first, get(f"{B}/next", 2, page)))
    return h["log"]["entries"][1]["response"]["content"]["text"]


# ---- the decoder ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw,decoded", [
    ("Ab%2bcD", "Ab+cD"), ("Ab%252BcD", "Ab+cD"), ("Ab&#43;cD", "Ab+cD"), ("Ab&#x2B;cD", "Ab+cD"),
    ("Ab&plus;cD", "Ab+cD"), ("Ab\\x2bcD", "Ab+cD"), ("Ab\\u002bcD", "Ab+cD"), ("Ab\\u{2b}cD", "Ab+cD"),
    ("a\\/b", "a/b"), ("O&aposNeil", "O'Neil"), ("O&#39Neil", "O'Neil"), ("%C3%A9t%E9", "été"),
    ("%u0020", " "), ("%25252541", "A"), ("\\ud83d\\ude00", "\U0001F600"), ("&amp;amp;", "&"),
])
def test_layers_decode_every_spelling(raw, decoded):
    assert Layers(raw).texts[-1] == decoded


def test_layers_map_a_match_back_to_whole_raw_escapes():
    raw = "x=Ab%252BcD!"
    L = Layers(raw)
    k = len(L.texts) - 1
    i = L.texts[k].index("Ab")
    a, b = L.raw_span(k, i, i + 5)
    assert raw[a:b] == "Ab%252BcD"


def test_layers_stop_at_the_depth_limit_and_on_plain_text():
    assert len(Layers("plain text").texts) == 1
    assert len(Layers("%" + "25" * 20 + "41").texts) == 6  # raw + 5 layers


def test_first_char_and_apply():
    assert first_char("%2561bel") == "a" and first_char("%26x") == "&" and first_char("") == ""
    assert apply("hello world", [(0, 5, "X"), (1, 3, "Y"), (6, 11, "Z")]) == ("X Z", 0)  # contained: covered
    assert apply("abcdef", [(0, 4, "L", 1), (2, 6, "K", 0)]) == ("abK", 1)  # a known value beats a longer shape


# ---- bug 7: a secret in any spelling -----------------------------------------------------------------------------------
SPELLINGS = {
    "lowercase-percent": re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), ENC),
    "double-percent": quote(ENC, safe=""), "partial-percent": TOK.replace("+", "%2B"),
    "decimal-entity": TOK.replace("+", "&#43;"), "hex-entity": TOK.replace("+", "&#x2B;"),
    "named-entity": TOK.replace("+", "&plus;"), "js-x": TOK.replace("+", "\\x2b"),
    "json-u": TOK.replace("+", "\\u002b").replace("/", "\\u002f"), "json-slash": TOK.replace("/", "\\/"),
    "entity-no-semicolon": TOK.replace("+", "&#43"),
    "quadruple-percent": quote(quote(quote(ENC, safe=""), safe=""), safe=""),
}


@pytest.mark.parametrize("name", sorted(SPELLINGS))
def test_bug7_a_secret_echoed_in_any_spelling_is_hidden(name):
    first = at(entry("POST", f"{B}/login", post=f"csrf_token={ENC}", rtype="Document", body="ok"), 1)
    out = _page_after(first, f"<p>{SPELLINGS[name]}</p>")
    assert "gH1jK2" not in out and "tfredacted" in out


def test_bug7_a_secret_in_a_script_in_any_spelling_is_hidden_too():
    first = at(entry("POST", f"{B}/login", post=f"csrf_token={ENC}", rtype="Document", body="ok"), 1)
    h, _ = redact_har(har(first, get(f"{B}/app.js", 2, f"var t='{SPELLINGS['js-x']}';", "Script",
                                     "application/javascript")))
    assert "gH1jK2" not in h["log"]["entries"][1]["response"]["content"]["text"]


def test_bug7_a_short_word_isnt_hunted_in_deep_layers_of_a_script():
    """Only token-like values are replaced in scripts, on every layer: a typed word never rewrites code."""
    first = at(entry("POST", f"{B}/s", post="password=apple", rtype="Document", body="ok"), 1)
    h, _ = redact_har(har(first, get(f"{B}/app.js", 2, "var f='%61pple';", "Script", "application/javascript")))
    assert "%61pple" in h["log"]["entries"][1]["response"]["content"]["text"]


# ---- bug 8: a URL-hidden personal value ----------------------------------------------------------------------------
LINKS = {
    "encoded-name": "/p?c%69ty=Testville+Annex", "js-separator": "/p?x=1\\x26city=Testville+Annex",
    "raw-space": "/p?city=Testville Annex", "percent-u": "/p?city=Testville%u0020Annex",
    "four-levels": "/p?next=" + quote(quote(quote(quote("/q?city=Testville Annex", safe=""), safe=""), safe=""), safe=""),
    "backtick": "`/p?city=Testville+Annex`", "pipe": "/p?city=Testville+Annex|x",
    "srcset-comma": "/p?city=Testville+Annex,x", "bracket": "[/p?city=Testville+Annex]",
    "brace": "{/p?city=Testville+Annex}", "entity-separator": "/p?x=1&amp;city=Testville+Annex",
    "plus-in-name": "/p?x=1&ci%74y=Testville%2BAnnex",
}


@pytest.mark.parametrize("name", sorted(LINKS))
def test_bug8_a_url_hidden_value_is_hidden_in_any_spelling(name):
    first = get(f"{B}/s?city=Testville+Annex", 0, "<p>x</p>")
    out = _page_after(first, f"<a>{LINKS[name]}</a>")
    assert "Testville" not in out and "tfredacted-field" in out, out


@pytest.mark.parametrize("link", ["/p?name=Annabel", "/p?name=Ann%61bel", "/p?name=Ann_b", "/p?name=Ann9"])
def test_bug8_a_longer_word_is_not_the_hidden_value(link):
    out = _page_after(get(f"{B}/s?name=Ann", 0, ""), f"<a href='{link}'>a</a>")
    assert link in out


def test_bug8_the_inverted_boundary_over_redacts_rather_than_leaks():
    """A7.5 B(i): Ann-Marie with Ann hidden becomes the placeholder then -Marie."""
    out = _page_after(get(f"{B}/s?name=Ann", 0, ""), "<a href='/p?name=Ann-Marie'>a</a>")
    assert re.search(r"name=tfredacted-field-\d+-Marie", out)


def test_bug8_a_hidden_input_echo_is_page_text_and_kept():
    """A7.5 B(ii): consistent with A1.7."""
    out = _page_after(get(f"{B}/s?name=Ann", 0, ""), '<input type="hidden" name="name" value="Ann">')
    assert 'value="Ann"' in out


# ---- bug 10: nested URLs in printed URLs ----------------------------------------------------------------------------
@pytest.mark.parametrize("depth", [1, 2, 3, 4])
def test_bug10_a_token_nested_deep_in_a_start_url_is_masked(depth):
    inner = "/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0"
    for _ in range(depth):
        inner = "/a?next=" + quote(inner, safe="")
    u = f"{B}/login?next=" + quote(inner, safe="")
    assert "9f8e7d6c5b4a" not in safe_url(u) and "9f8e7d6c5b4a" not in safe_start_url(u)


# ---- the prefilter (A7.5 B(iii)) ------------------------------------------------------------------------------------
def test_a_big_body_is_decoded_when_a_plain_run_of_a_value_is_there(monkeypatch):
    first = at(entry("POST", f"{B}/login", post=f"csrf_token={ENC}", rtype="Document", body="ok"), 1)
    import trumanflow.redact as redact_mod
    monkeypatch.setattr(redact_mod, "FULL_SCAN_CHARS", 1_000_000)  # the 16 MB limit, lowered for speed
    pad = "<p>filler &amp; text</p>" * (1_000_000 // 20)
    out = _page_after(first, pad + SPELLINGS["decimal-entity"])
    assert "gH1jK2" not in out
