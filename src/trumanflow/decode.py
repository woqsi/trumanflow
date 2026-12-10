"""Decode-then-match (A7.5 B): one way to find a value in text however it's escaped.

`layers(text)` decodes text one layer at a time, up to MAX_LAYERS or until a layer changes nothing. A layer undoes
percent-escapes (any hex case, UTF-8), `%uHHHH`, HTML entities (numeric or named, with or without `;`), JS escapes
(`\\xHH`, `\\uHHHH` with surrogate pairs, `\\u{H...}`) and JSON escapes (`\\/`, `\\"`, `\\\\`, `\\n` ...). `+` isn't
decoded: it's one character for one, so a needle is searched with `+` for its spaces instead. Each layer keeps a map
back to the layer before it, so `raw_span` gives the exact raw text a match came from, widened to whole escapes.
"""

from __future__ import annotations

import html.entities
import re
from bisect import bisect_right

MAX_LAYERS = 5
# Bodies over this size are decoded only when the raw text holds a plain run of some hidden value (the README's
# Limits say so): an echo that escapes even its letters and digits is found in smaller bodies only.
FULL_SCAN_CHARS = 16_000_000  # full depth costs ~1.5x one layer, linear (16 MB: ~15 s); r11_03
ESCAPE_CHARS = ("%", "&", "\\")

_ENT = html.entities.html5
_TOKEN = re.compile(
    r"(?P<pct>(?:%[0-9a-fA-F]{2})+)"
    r"|%[uU](?P<pu>[0-9a-fA-F]{4})"
    r"|&#0*(?P<dec>[0-9]{1,7});?"
    r"|&#[xX]0*(?P<hex>[0-9a-fA-F]{1,6});?"
    r"|&(?P<name>[A-Za-z][A-Za-z0-9]{1,31});?"
    r"|\\x(?P<jx>[0-9a-fA-F]{2})"
    r"|\\u\{(?P<jub>[0-9a-fA-F]{1,6})\}"
    r"|\\u(?P<ju>[0-9a-fA-F]{4})"
    r"|\\(?P<esc>[/\"'\\nrtbf])")
_LOW = re.compile(r"\\u([dD][c-fC-F][0-9a-fA-F]{2})")
_ESC = {"/": "/", '"': '"', "'": "'", "\\": "\\", "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}
# For secret shapes only (`Layers.shape`): a control character is NUL, neither whitespace nor a word character, so
# `basic\nfunctionality` isn't a Basic auth header and `123\n456\n7890` isn't a phone number; a tab stays a space
# (`Bearer\t<token>` is one). Known values are matched against the true decoded text (Fable diff review R3, #1-2).
SHAPE_MAP = {c: 0 for c in range(32)} | {0x7F: 0}
BEARER_MAP = SHAPE_MAP | {0x09: 0x20}  # only `Bearer<TAB>token` reads a tab as a space: TSV numbers aren't phones


def has_escapes(text: str) -> bool:
    return any(c in text for c in ESCAPE_CHARS)


def _chr(n: int) -> str | None:
    try:
        return chr(n) if 0 < n <= 0x10FFFF else None
    except ValueError:
        return None


def _entity(m) -> tuple[str | None, int]:
    """(decoded, raw length) of a named entity. Without `;` the longest name that is an entity counts, as a browser
    reads `&aposNeil` as an apostrophe then `Neil`; some it reads only with `;` are taken too (decoding more only
    finds more)."""
    name = m.group("name")
    if m.group(0).endswith(";") and name + ";" in _ENT:
        return _ENT[name + ";"], len(m.group(0))
    for n in range(len(name), 1, -1):
        p = name[:n]
        for k in (p, p + ";"):
            if k in _ENT:
                return _ENT[k], 1 + n
    return None, len(m.group(0))


def _utf8(run: str, start: int):
    """A run of %HH as (char, raw_start, raw_len) pieces: UTF-8 where it decodes, a byte as Latin-1 where it doesn't."""
    bs = bytes(int(run[i + 1:i + 3], 16) for i in range(0, len(run), 3))
    i, out = 0, []
    while i < len(bs):
        b = bs[i]
        n = 1 if b < 0x80 else 2 if 0xC2 <= b <= 0xDF else 3 if 0xE0 <= b <= 0xEF else 4 if 0xF0 <= b <= 0xF4 else 0
        ch = None
        if n:
            try:
                ch = bs[i:i + n].decode("utf-8")
            except UnicodeDecodeError:
                ch = None
        if ch is None or len(ch) != 1:
            ch, n = chr(b), 1
        out.append((ch, start + 3 * i, 3 * n))
        i += n
    return out


def decode_once(text: str):
    """One layer: (decoded text, segments, changed). Segments are four parallel arrays (compact: a 20 MB body of
    escapes is one segment, not millions of tuples; Fable review of the round-10 fixes): dec_start, src_start, width
    (each decoded character is `width` source characters from src_start on; 1 for plain text), and whole (for a
    character run whose source can't be split, e.g. an entity decoding to two characters: every character maps to
    the whole source span of that length; width 0)."""
    from array import array
    parts: list[str] = []
    D, A, W, N = array("q"), array("q"), array("q"), array("q")
    pos = dec = 0
    changed = False

    def run(a, w, count):
        """count characters, each w source characters, from a: merged into the last segment when it continues it."""
        nonlocal dec
        if D and W[-1] == w and N[-1] == 0 and A[-1] + (dec - D[-1]) * w == a:
            dec += count
            return
        D.append(dec)
        A.append(a)
        W.append(w)
        N.append(0)
        dec += count

    def lit(a, b):
        if b > a:
            parts.append(text[a:b])
            run(a, 1, b - a)

    def esc(ch, a, n):
        nonlocal dec, changed
        parts.append(ch)
        changed = True
        if len(ch) == 1:
            run(a, n, 1)
        else:
            D.append(dec)
            A.append(a)
            W.append(0)
            N.append(n)
            dec += len(ch)

    while True:
        m = _TOKEN.search(text, pos)
        if not m:
            break
        lit(pos, m.start())
        end = m.end()
        kind = m.lastgroup
        if kind == "pct":
            for ch, a, n in _utf8(m.group(0), m.start()):
                esc(ch, a, n)
        else:
            ch = None
            if kind == "pu":
                ch = _chr(int(m.group("pu"), 16))
            elif kind == "dec":
                ch = _chr(int(m.group("dec")))
            elif kind == "hex":
                ch = _chr(int(m.group("hex"), 16))
            elif kind == "name":
                ch, n = _entity(m)
                end = m.start() + n
            elif kind == "jx":
                ch = chr(int(m.group("jx"), 16))
            elif kind == "jub":
                ch = _chr(int(m.group("jub"), 16))
            elif kind == "ju":
                n = int(m.group("ju"), 16)
                low = _LOW.match(text, end) if 0xD800 <= n <= 0xDBFF else None
                if low:
                    n = 0x10000 + ((n - 0xD800) << 10) + (int(low.group(1), 16) - 0xDC00)
                    end = low.end()
                ch = _chr(n)
            elif kind == "esc":
                ch = _ESC[m.group("esc")]
            if ch is None or ch == "":
                lit(m.start(), end)
            else:
                esc(ch, m.start(), end - m.start())
        pos = end
    lit(pos, len(text))
    return "".join(parts), (D, A, W, N), changed


class Layers:
    """text decoded layer by layer: `texts[0]` is the raw text; `raw_span(k, a, b)` maps a span of layer k back."""

    def __init__(self, text: str, max_layers: int = MAX_LAYERS):
        self.texts = [text]
        self.segs: list[list] = [[]]
        self.starts: list[list[int]] = [[]]
        self._shapes: dict[tuple, str] = {}
        cur = text
        for _ in range(max_layers):
            if not has_escapes(cur):
                break
            nxt, segs, changed = decode_once(cur)
            if not changed:
                break
            self.texts.append(nxt)
            self.segs.append(segs)
            self.starts.append(segs[0])
            cur = nxt

    def shape(self, k: int, tab_space: bool = False) -> str:
        """Layer k's text for secret-shape regexes: control characters as NUL (same length). tab_space: a tab as a
        space, for the Bearer/Basic shape only (Fable third pass #8)."""
        if (k, tab_space) not in self._shapes:
            self._shapes[(k, tab_space)] = self.texts[k].translate(BEARER_MAP if tab_space else SHAPE_MAP)
        return self._shapes[(k, tab_space)]

    def _span(self, k: int, i: int) -> tuple[int, int]:
        D, A, W, N = self.segs[k]
        j = bisect_right(D, i) - 1
        if W[j]:
            s = A[j] + (i - D[j]) * W[j]
            return s, s + W[j]
        return A[j], A[j] + N[j]

    def raw_span(self, k: int, a: int, b: int) -> tuple[int, int]:
        """The raw span of layer k's text[a:b] (b > a), widened to whole escapes."""
        while k > 0:
            a, b = self._span(k, a)[0], self._span(k, b - 1)[1]
            k -= 1
        return a, b


def first_char(s: str) -> str:
    """The first character of s once fully decoded ("" for none): `%61bel` and `%2561bel` start with "a"."""
    s = s[:64]
    for _ in range(MAX_LAYERS):
        if not s or s[0] not in ESCAPE_CHARS:
            break
        s, _, changed = decode_once(s)
        if not changed:
            break
    return s[:1]


def _greedy(spans) -> tuple[list, int]:
    """Non-overlapping spans, longest first; how many partly overlapped a chosen one (contained ones are covered)."""
    from bisect import bisect_left, insort
    starts: list[int] = []
    ends: dict[int, int] = {}
    chosen, dropped = [], 0
    for sp in sorted(spans, key=lambda x: (x[0] - x[1], x[0])):
        a, b = sp[0], sp[1]
        i = bisect_left(starts, a)
        hit = [starts[j] for j in (i - 1, i) if 0 <= j < len(starts) and starts[j] < b and ends[starts[j]] > a]
        if hit:
            if not all(h <= a and b <= ends[h] for h in hit):
                dropped += 1
            continue
        insort(starts, a)
        ends[a] = b
        chosen.append(sp)
    return chosen, dropped


def apply(text: str, spans) -> tuple[str, int]:
    """Replace raw spans (start, end, replacement, priority) in one pass. Priority 0 is a known value, 1 a secret
    shape. A shape that fully contains known values replaces them (a card number holding a known PIN is one card); a
    shape that only partly overlaps one is dropped, and a known value wins. A replacement may be a callable, called
    only for a span that's kept. Returns (text, spans dropped by a partial overlap): the caller runs again so a
    dropped value is found in what's left (Fable diff review R2, #4)."""
    from bisect import bisect_left
    known, d1 = _greedy([sp for sp in spans if (sp[3] if len(sp) > 3 else 0) == 0])
    shapes, d2 = _greedy([sp for sp in spans if (sp[3] if len(sp) > 3 else 0) != 0])
    dropped = d1 + d2
    known.sort()
    kstarts = [k[0] for k in known]
    removed: set[int] = set()
    final = []
    for sp in shapes:
        a, b = sp[0], sp[1]
        j = max(0, bisect_left(kstarts, a) - 1)
        over = []
        while j < len(known) and known[j][0] < b:
            if known[j][1] > a:
                over.append(j)
            j += 1
        if any(known[x][0] <= a and b <= known[x][1] for x in over):
            continue  # inside (or the same as) a known value's span: the known value wins, nothing left over (#9)
        if any(not (a <= known[x][0] and known[x][1] <= b) for x in over):
            dropped += 1
            continue
        removed.update(over)
        final.append(sp)
    final += [k for i, k in enumerate(known) if i not in removed]
    out, pos = [], 0
    for sp in sorted(final, key=lambda x: x[0]):
        rep = sp[2]() if callable(sp[2]) else sp[2]
        out += [text[pos:sp[0]], rep]
        pos = sp[1]
    out.append(text[pos:])
    return "".join(out), dropped
