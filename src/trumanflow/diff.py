"""Where did the agent's run first differ from the recording?

* **Steps** are page loads, XHR, Fetch and EventSource, and any non-GET except OPTIONS. Assets are left out, and
  so is background (beacons, requests only NetLog saw, `--background`).
* **Repeats** of one step key are one step. **Chains** (GET/HEAD requests to one path, a single query parameter
  changing, each within 2 s of the last: autocomplete, cursor polling) need only their last member. An agent's
  chain member that isn't on the tape folds only in a typing chain.
* **Order** comes from the recording's timings: step j is before k only if j finished before k started.
  Repeated GET/HEAD steps (polling) are unordered: a timer sets their position, not the flow.
* The **first divergence** is the first agent step that's off-script, sent different values, fields or query,
  or skipped ahead of a step it should have made first. With none, missed steps make it `ended-early`.
"""

from __future__ import annotations

import re
import shlex
import unicodedata
from dataclasses import asdict
from urllib.parse import urlsplit

from .tape import Tape, is_step, recorded_body, started_epoch
from .values import (
    PLACEHOLDER_RE,
    canonical,
    field_name,
    generated_by_name,
    ignored,
    norm_path,
    query_layout,
    query_values,
    repeated_names,
    secret_field,
)

ASSET_EXT = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|map)(\?|$)", re.I)
KINDS = ("missed", "off-script", "values", "fields", "query", "order", "folded", "secrets")  # `any` is all (#76)
# `secrets`: a write step with a typed-secret field (a password, PIN, OTP, CVV) that wasn't compared because the
# tape has no keyed hash for it (A1.7/AC 30 without --hash-secrets). Never a silent pass: listed, counted on the last
# line, failable (#55, Option B)
FILL_GAP = 0.1  # A4.4: a two-event fill sends its two requests within 100 ms
CHAIN_GAP = 2.0
SCHEMA_VERSION = 1


def _agent_step(call) -> bool:
    if call.background or call.method == "OPTIONS":
        return False
    if call.method not in ("GET", "HEAD"):
        return True
    if call.resource_type:
        return call.resource_type in ("Document", "XHR", "Fetch", "EventSource")
    return not ASSET_EXT.search(call.url)


_IGNORE: frozenset = frozenset()  # --ignore-param names for the report being built (set by diff())


def _origins(url: str, q: dict) -> dict:
    """The parameter each path of q came from (a repeat's `tag[1]` is `tag`, a literal `tag%5B1%5D` is `tag[1]`)."""
    org = query_layout(url)[1]
    return {k: org.get(k) for k in q}


def _plain_query(url: str, vol=()) -> dict:
    """The query without generated values and --ignore-param names: with `--ignore-param since`, cursor polls are
    repeats, one step (QA r4 items 5, 6)."""
    reps = repeated_names(url)
    values, origins, groups = query_layout(url)
    q = {k: v for k, v in values.items()
         if k not in vol and not generated_by_name(k, repeats=reps) and not ignored(k, _IGNORE, reps, origins)}
    for names in groups.values():  # repeated keys are a multiset (QA r4 item 7)
        names = [x for x in names if x in q]
        for x, v in zip(names, sorted((q[x] for x in names), key=canonical)):  # mixed `{}` and text (r13 Fable)
            q[x] = v
    return q


def _path_key(url: str) -> str:
    return "/".join("*" if PLACEHOLDER_RE.fullmatch(s) else s for s in norm_path(urlsplit(url).path or "/").split("/"))


def _chain_link(m1: str, u1: str, t1: float | None, vol1, m2: str, u2: str, t2: float | None, vol2) -> int | None:
    """None if not a chain link; else how many query parameters differ (0 or 1)."""
    if m1 != m2 or t1 is None or t2 is None or not (0 <= t2 - t1 <= CHAIN_GAP):
        return None
    a, b = urlsplit(u1), urlsplit(u2)
    # one path exactly: two different hidden segments are two paths, not one wildcard (QA r7 Codex 3)
    if (a.scheme, a.netloc.lower(), norm_path(a.path or "/")) != (b.scheme, b.netloc.lower(), norm_path(b.path or "/")):
        return None
    q1, q2 = _plain_query(u1, vol1), _plain_query(u2, vol2)
    if set(q1) != set(q2) or _origins(u1, q1) != _origins(u2, q2):  # same paths from other parameters (3a)
        return None
    n = sum(1 for k in q1 if q1[k] != q2[k])
    return n if n <= 1 else None


def _non_latin(s: str) -> bool:
    return any(ch.isalpha() and "LATIN" not in unicodedata.name(ch, "") for ch in s)


def _one_edit(a: str, b: str) -> bool:
    """b is a with one character inserted or deleted anywhere (not substituted)."""
    if abs(len(a) - len(b)) != 1:
        return False
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def _latin(ch: str) -> bool:
    return ch.isalpha() and (ch.isascii() or "LATIN" in unicodedata.name(ch, ""))


def _no_latin(s: str) -> bool:
    """Non-Latin letters only (spaces and marks allowed): what an input method produces."""
    return bool(s) and _non_latin(s) and not any(_latin(ch) for ch in s)


def _script(ch: str) -> str:
    n = unicodedata.name(ch, "")
    if n.startswith(("HANGUL", "HALFWIDTH HANGUL")):
        return "hangul"
    if n.startswith(("HIRAGANA", "KATAKANA", "HALFWIDTH KATAKANA")) or ch in "ーｰ":
        return "kana"
    if n.startswith("CJK") or ch in "々〆":  # the iteration mark 々 is written with kanji (A6.5b)
        return "han"
    return "latin" if _latin(ch) else "other"


def _jamo(s: str) -> list[str]:
    """Hangul as its letters, whether written as syllables, conjoining jamo or compatibility jamo (김 -> ㄱ ㅣ ㅁ):
    initial and final forms of one consonant count as one letter, so 김 -> 기미 is composition too."""
    out: list[str] = []
    for ch in unicodedata.normalize("NFKD", s):
        n = unicodedata.name(ch, "")
        for p in ("HANGUL CHOSEONG ", "HANGUL JUNGSEONG ", "HANGUL JONGSEONG ", "HANGUL LETTER "):
            if n.startswith(p):
                n = n[len(p):]
                break
        # A6.5b: a compound vowel or final is typed as two letters (ㅗ + ㅏ -> ㅘ, ㄴ + ㅎ -> ㄶ)
        out.extend(_COMPOUND_VOWELS.get(n) or (n.split("-") if "-" in n else [n]))
    return out


_COMPOUND_VOWELS = {"WA": ["O", "A"], "WAE": ["O", "AE"], "OE": ["O", "I"], "WEO": ["U", "EO"], "WE": ["U", "E"],
                    "WI": ["U", "I"], "YI": ["EU", "I"]}


def _units(s: str) -> tuple:
    """A value as the keys typed: each character, and Hangul as its letters (김 -> ㄱ ㅣ ㅁ). Prefix and one-edit
    tests on these see a Korean backspace (깁 -> 기) and composing in place (전호 -> 전화) as typing (A6.5b)."""
    out: list[str] = []
    for ch in s:
        out.extend(_jamo(ch) if _script(ch) == "hangul" else [ch])
    return tuple(out)


def _upre(a: str, b: str) -> bool:
    """a is a prefix of b, key by key."""
    ua, ub = _units(a), _units(b)
    return ub[:len(ua)] == ua


def _uedit(a: str, b: str) -> bool:
    """b is a with one key inserted or deleted anywhere, key by key."""
    return _one_edit(_units(a), _units(b))


COMPOSE_RUN = 12  # A6.3: a composition step replaces at most this many trailing characters


def _jamo_letter(ch: str) -> bool:
    return unicodedata.name(ch, "").startswith(("HANGUL LETTER ", "HANGUL CHOSEONG ", "HANGUL JUNGSEONG ",
                                                "HANGUL JONGSEONG "))


def _composable(ch: str) -> bool:
    """Input an input method composes from: Latin letters, kana, Hangul letters (jamo). A Hangul syllable still
    being typed (기 before 김) is jamo too; the Hangul rule below only lets its letters grow."""
    return _latin(ch) or _script(ch) in ("kana", "hangul") or _jamo_letter(ch)


def _composed(s: str) -> bool:
    """What an input method composes into: Han, kana, Hangul (letters or syllables), nothing Latin."""
    return bool(s) and all(_script(ch) in ("han", "kana", "hangul") or not ch.isalpha() for ch in s) \
        and any(ch.isalpha() for ch in s)


def _kana_swap(s: str) -> str:
    """Hiragana <-> katakana, the same reading (らっぷ <-> ラップ)."""
    out = []
    for ch in s:
        o = ord(ch)
        out.append(chr(o + 0x60) if 0x3041 <= o <= 0x3096 else chr(o - 0x60) if 0x30A1 <= o <= 0x30F6 else ch)
    return "".join(out)


def _compose(a: str, b: str, limit: int | None) -> bool:
    """`b` is `a` with a trailing run of composable input replaced by what it composes into (A5.3, A6.3, A6.4):
    * Hangul: the letters only grow (ㄱ -> 기 -> 김, 김ㅊ -> 김치, 김 -> 기미); 김 -> 박 replaces a word, so it isn't;
    * kana alone: into kanji (とうきょう -> 東京), or into the other kana with the same reading (らっぷ -> ラップ);
      たなか -> すずき isn't;
    * with Latin letters (romaji, pinyin, a Latin run left over): the whole trailing Latin run goes, and the result
      holds no Latin letter (bobby -> bobж keeps one, so it isn't: QA r5 item 5). A run of 3 or fewer Latin letters
      may become any non-Latin script (A5.3); a longer one, or the last step's, only Han, kana or Hangul (A6.4).
    Finished words (山田 -> 田中) aren't composable input. `limit`: the longest run replaced (None: any, the last step)."""
    if a == b:
        return False
    top = len(a) if limit is None else min(limit, len(a))
    for k in range(1, top + 1):
        head, tail = a[:-k], a[-k:]
        if not (_composable(tail[0]) or tail[0].isspace()):
            break  # input methods compose letters: a digit or mark ends the run (nihao1 isn't input; QA r7 item 4)
        if not b.startswith(head) or len(b) <= len(head) or not any(ch.isalpha() for ch in tail):
            continue
        new = b[len(head):]
        if limit is not None and len(new) > limit:
            continue
        hangul_tail = all(_script(ch) == "hangul" or not ch.isalpha() for ch in tail)
        if hangul_tail and all(_script(ch) == "hangul" or not ch.isalpha() for ch in new):
            jt, jn = _jamo(tail), _jamo(new)
            if len(jn) > len(jt) and jn[:len(jt)] == jt:
                return True
            continue
        if any(_latin(ch) for ch in tail):
            if head and _latin(head[-1]):
                continue  # not the whole trailing Latin run
            others = {_script(ch) for ch in tail if ch.isalpha() and not _latin(ch)}
            if others - {"kana"} or (others and not any(_script(c) == "han" for c in new)):
                continue  # finished text before the Latin run (김a, さとうk) isn't input; romaji+kana into kanji is
            word = re.split(r"\s", head)[-1]
            if any(_script(ch) == "hangul" for ch in word) or (
                    any(_script(ch) == "hangul" for ch in head) and any(_script(ch) == "hangul" for ch in new)):
                continue  # a Korean IME never types Latin: Latin in a Hangul word (김a, 김-a), or turning into Hangul
                #           after Hangul (안녕 a -> 안녕 치), isn't its input. Kana or Han after a space is another
                #           input method (김치 ta -> 김치 た) (QA r9 G1, Fable diff reviews)
            if _composed(new) or (len(tail) <= 3 and limit is not None and _no_latin(new)):
                return True
            continue
        if all(_script(ch) == "kana" or not ch.isalpha() for ch in tail):
            if any(_script(ch) == "han" for ch in new) and _composed(new):
                return True
            wide = unicodedata.normalize("NFKC", new)  # half-width katakana (ﾃｽﾄ) is テスト
            if wide in (_kana_swap(tail), tail) and wide != tail or _kana_swap(tail) == new:
                return True
    return False


def _ime_step(a: str, b: str) -> bool:
    """An input method composing as you type (A5.3, A6.3): up to 12 trailing characters of composable input become
    what they compose into, and the rest stays."""
    return _compose(a, b, COMPOSE_RUN)


def _convert_step(a: str, b: str) -> bool:
    """The last step only (A1.6d rule 4, A6.4): the person confirms the input method's conversion (nihao -> 你好,
    iphone kesu -> iphone ケース, らっぷ -> ラップ). The replaced run must be composable input and the result in a
    composed script, so replacing a finished word with another (김 -> 박, 山田 -> 田中) isn't a conversion."""
    return _compose(a, b, None)


def _typing(qs: list[dict], rel=None) -> bool:
    """A typing chain (A1.6d): 3+ members, and every step between consecutive values is typing:
    * a prefix extension or truncation (typing, backspace, paste);
    * one character inserted or deleted anywhere (a mid-word edit), not substituted;
    * an input method composing (a trailing Latin run becoming kana);
    * and only for the last step: the value replaced outright by one with non-Latin script (an IME conversion).
    An empty value ends a chain before this check (see _chain_members).
    rel(i, k): for a hidden value (a placeholder), the step's relation from the recording's chain mark (A6.5c);
    placeholder text itself never makes a typing step (QA r6 item 2)."""
    if len(qs) < 3:
        return False
    n = len(qs) - 1
    for i, (a, b) in enumerate(zip(qs, qs[1:]), 1):
        for k in set(a) | set(b):
            x, y = str(a.get(k, "")), str(b.get(k, ""))
            if x == y:
                continue
            if PLACEHOLDER_RE.search(x) or PLACEHOLDER_RE.search(y):
                r = rel(i, k) if rel else None
                if r == "t" or (r == "c" and i == n):
                    continue
                return False
            if _upre(y, x) or _upre(x, y) or _uedit(x, y) or _ime_step(x, y):
                continue
            if i == n and _convert_step(x, y):
                continue
            return False
    return True


def _chain_members(items) -> dict[int, dict]:
    """items: [(id, method, url, t, vol[, (mark, index)])] in arrival order. Returns, for every chain member,
    {id: {"typing", "last", "fast2", "value", "pos", "ids", "vals"}}: whether the chain is a typing chain (A1.6d,
    used on the recorded side), whether this is the chain's last member, whether the chain is two members within
    100 ms (A4.4), the member's varying value, its position, and the chain's member ids and values. The caller
    decides what folds: the recorded side by A1.6d (#90: unchanged and frozen), the agent side by strict prefixes.

    * Only GET and HEAD chains fold (A1.1). A write ends every open chain on its own origin; a write to another
      origin (an analytics POST while the person types) doesn't (A2.7).
    * A read to another path in between (a poll) doesn't break a chain: chains are followed per path.
    * A chain needs at least one link where a parameter changed: identical requests are repeats, not chains.
    * An empty value after a non-empty one ends a chain (a cleared box); an empty value may start one (A4.2).
    """
    members: dict[int, dict] = {}
    open_: dict[tuple, dict] = {}

    def close(ch):
        run = ch["run"]
        if len(run) > 1 and ch["changed"]:
            qs = [_plain_query(x[2], x[4]) for x in run]

            def rel(i, k, run=run):
                """A6.5c: the recording's mark, only for a step between the two entries it names."""
                if len(run[i]) <= 5 or len(run[i - 1]) <= 5:
                    return None
                return (mark_link(run[i][5][0], run[i - 1][5][1]) or {}).get(k)
            keys = {k for a, b in zip(qs, qs[1:]) for k in set(a) | set(b) if str(a.get(k, "")) != str(b.get(k, ""))}
            vk = next(iter(keys)) if len(keys) == 1 else None
            # A1.6d: one parameter varies over the whole chain (QA r7 Codex 2), and an identical retry isn't a
            # member of its own (Codex 4: 1, 1, 12 is the two values 1 and 12)
            distinct = [q for i, q in enumerate(qs) if i == 0 or q != qs[i - 1]]
            typing = vk is not None and len(distinct) >= 3 and _typing(qs, rel)
            vals = [str(q.get(vk, "")) for q in qs] if vk is not None else [None] * len(qs)
            t0, t1 = run[0][3], run[-1][3]
            fast2 = len(run) == 2 and t0 is not None and t1 is not None and abs(t1 - t0) <= FILL_GAP
            ids = [x[0] for x in run]
            for i, x in enumerate(run):
                members[x[0]] = {"typing": typing, "last": i == len(run) - 1, "fast2": fast2, "value": vals[i],
                                 "pos": i, "ids": ids, "vals": vals, "n": len(distinct)}

    for it in items:
        method = it[1]
        u = urlsplit(it[2])
        origin = (u.scheme, u.netloc.lower())
        if method not in ("GET", "HEAD"):
            for k in [k for k in open_ if k[1:3] == origin]:
                close(open_.pop(k))
            continue
        k = (method, *origin, norm_path(u.path or "/"))
        ch = open_.get(k)
        if ch is not None:
            last = ch["run"][-1]
            d = _chain_link(last[1], last[2], last[3], last[4], it[1], it[2], it[3], it[4])
            a_q, b_q = _plain_query(last[2], last[4]), _plain_query(it[2], it[4])
            cleared = any(str(a_q.get(x, "")) != str(b_q.get(x, "")) and str(b_q.get(x, "")) == ""
                          for x in set(a_q) | set(b_q))
            varied = [x for x in set(a_q) | set(b_q) if str(a_q.get(x, "")) != str(b_q.get(x, ""))]
            # a chain is one box: another parameter changing ends it (QA r8 T2: cat&lang=en, then cat&lang=fr)
            other_box = d == 1 and ch.get("vk") is not None and varied != [ch["vk"]]
            if d is not None and not cleared and not other_box:
                ch["run"].append(it)
                ch["changed"] = ch["changed"] or d == 1
                if d == 1:
                    ch["vk"] = varied[0]
                continue
            close(ch)  # a cleared box ends the chain, and may start the next one (A4.2)
        open_[k] = {"run": [it], "changed": False, "vk": None}
    for ch in open_.values():
        close(ch)
    return members


def step_key(e: dict) -> tuple:
    """Method, origin, path, query (without generated values), body field names and value hashes."""
    req = e["request"]
    vol = e.get("_tfVolatile") or {}
    pq = _plain_query(req["url"], vol.get("query") or [])
    # an empty GraphQL `variables={}` is a value too, written as text so the key can be hashed (QA r13_52)
    q = tuple(sorted((k, v if isinstance(v, str) else canonical(v)) for k, v in pq.items())) + \
        tuple(sorted(_origins(req["url"], pq).items()))
    body = recorded_body(e) or {}
    names = tuple(sorted({field_name(p) for p in body}))
    hashes = (e.get("_tfValues") or {}).get("body") or {}
    vals = tuple(sorted((p, hashes.get(p) or canonical(v)) for p, v in body.items() if p not in (vol.get("body") or [])))
    u = urlsplit(req["url"])
    # The path as recorded: two different hidden tokens (/reset/<A>, /reset/<B>) have different placeholders and
    # are two steps; the same token twice is one placeholder (QA r5 item 8)
    return (req["method"], f"{u.scheme}://{u.netloc}".lower(), norm_path(u.path or "/"), q, names, vals)


def _end(e: dict) -> float | None:
    s = started_epoch(e)
    t = e.get("time")
    if s is None or not t or float(t) <= 0:
        return None
    return s + float(t) / 1000.0


def _mono(e: dict) -> float | None:
    v = e.get("_tfStart")
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _before(j: dict, k: dict) -> bool:
    """Recorded step j is before k only if j finished before k started. No timings: unordered. Recordings carry
    Chrome's monotonic start time (`_tfStart`, microsecond precision); other HARs use startedDateTime."""
    mj, mk = _mono(j), _mono(k)
    tj, tk = j.get("time"), k.get("time")
    if mj is not None and mk is not None and isinstance(tj, (int, float)) and isinstance(tk, (int, float)) \
            and tj > 0 and tk > 0:
        return mj + tj / 1000.0 <= mk
    end_j, start_k = _end(j), started_epoch(k)
    return end_j is not None and start_k is not None and _end(k) is not None and end_j <= start_k


def _rec(e: dict) -> dict:
    return {"index": e["_index"], "method": e["request"]["method"], "url": e["request"]["url"]}


def _relation(a: str, b: str) -> str | None:
    """How the value b follows a, as A1.6d sees one step: "t" a typing step, "c" only as a chain's last step (a
    conversion), None not typing."""
    if a == b:
        return None
    if _upre(b, a) or _upre(a, b) or _uedit(a, b) or _ime_step(a, b):
        return "t"
    return "c" if _convert_step(a, b) else None


def mark_chains(entries: list[dict]) -> int:
    """A5.1, A6.5c, A7.2: at redaction, from the raw values, before placeholders hide them. Each GET/HEAD read gets
    `_tfChain: {"links": [[i, {param: "t"|"c"}], ...]}`: for each of the last few reads of the same method, origin
    and path (entry i), and each parameter whose value differs, whether the step from that read to this one is
    typing. The mark holds no value and decides nothing by itself: at run time the diff builds chains with the run's
    own options (--ignore-param, --background, the 2 s gap) and uses a link only for a step between the two entries
    it names. A mark copied onto a write or another read changes nothing, placeholder text never makes a chain, and
    the tape seal (A7.1) covers the marks. Returns how many entries were marked."""
    last: dict[tuple, list[int]] = {}
    order = sorted(range(len(entries)), key=lambda i: (started_epoch(entries[i]) or 0, i))
    n = 0
    for i in order:
        e = entries[i]
        req = e.get("request") or {}
        method = (req.get("method") or "GET").upper()
        if method not in ("GET", "HEAD"):
            continue
        u = urlsplit(req.get("url", ""))
        k = (method, u.scheme, u.netloc.lower(), norm_path(u.path or "/"))
        before = last.setdefault(k, [])
        e.pop("_tfChain", None)
        qb = query_values(req.get("url", ""))
        links = []
        # A7.2: a link to each of the last few reads of the path, not only the one before: the run may drop a read
        # in between (a --background poll, an aborted request with status 0) and link the reads around it
        for j in reversed(before[-MARK_LOOKBACK:]):
            qa = query_values(entries[j]["request"]["url"])
            rel = {}
            for p in set(qa) & set(qb):
                a, b = str(qa[p]), str(qb[p])
                if a != b and not PLACEHOLDER_RE.search(a) and not PLACEHOLDER_RE.search(b):
                    r = _relation(a, b)
                    if r:
                        rel[p] = r
            if rel:
                prev = entries[j].get("_index", j)
                links.append([prev if isinstance(prev, int) and not isinstance(prev, bool) else j, rel])
        before.append(i)
        if links:
            e["_tfChain"] = {"links": links}
            n += 1
    return n


MARK_LOOKBACK = 4


def mark_link(mark, prev_index) -> dict | None:
    """The relations a chain mark records for the step from entry `prev_index` to this one, if it records one."""
    if not isinstance(mark, dict):
        return None
    for link in mark.get("links") or []:
        if isinstance(link, list) and len(link) == 2 and link[0] == prev_index and isinstance(link[1], dict):
            return link[1]
    return None


def diff(tape: Tape, ignore: str | None = None, fail_on: tuple = ()) -> dict:
    global _IGNORE
    _IGNORE = frozenset(tape.ignore)
    ign = re.compile(ignore) if ignore else None
    by_index = {e["_index"]: e for e in tape.entries}

    # ---- recorded side -----------------------------------------------------------------------------------
    rec = [e for e in tape.entries if (e.get("response") or {}).get("status") and is_step(e, tape.bg)
           and not (ign and ign.search(e["request"]["url"]))]
    rec.sort(key=lambda e: (started_epoch(e) or 0, e["_index"]))
    # A5.1, A6.5c: chains are built here, with this run's options; a hidden value's steps come from the marks
    unsealed = getattr(tape, "seal", None) == "broken"  # A7.1: nothing folds on a tape changed since its seal
    rec_members = {} if unsealed else _chain_members(
        [(e["_index"], e["request"]["method"], e["request"]["url"], started_epoch(e),
          (e.get("_tfVolatile") or {}).get("query") or [], (e.get("_tfChain"), e["_index"])) for e in rec])
    key_of: dict[int, tuple] = {e["_index"]: step_key(e) for e in rec}
    required: dict[tuple, dict] = {}  # key -> first recorded entry, in recorded order
    rec_count: dict[tuple, int] = {}
    for e in rec:
        k = key_of[e["_index"]]
        rec_count[k] = rec_count.get(k, 0) + 1
        m = rec_members.get(e["_index"]) or {}
        if not m.get("typing") or m.get("last"):  # A1.6d: only a typing chain folds, never its last member
            required.setdefault(k, e)
    first_of: dict[tuple, dict] = {}
    for e in rec:
        first_of.setdefault(key_of[e["_index"]], e)

    # ---- agent side --------------------------------------------------------------------------------------
    calls = [c for c in tape.calls if not (ign and ign.search(c.url))]
    background = {"made": sum(1 for c in calls if c.background and c.entry is not None),
                  "not_on_tape": [{"method": c.method, "url": c.url} for c in calls if c.background and c.entry is None]}
    step_calls = [c for c in calls if _agent_step(c)]
    vol_of = {c.seq: ((by_index.get(c.entry) or {}).get("_tfVolatile") or {}).get("query") or [] for c in step_calls}
    raw = getattr(tape, "raw_urls", {}) or {}  # A5.1: chains from the agent's raw values; the report prints c.url
    agent_members = {} if unsealed else \
        _chain_members([(c.seq, c.method, raw.get(c.seq, c.url), c.t, vol_of[c.seq]) for c in step_calls])
    # An agent member that isn't on the tape folds only in a typing chain (A1.6c); otherwise it's off-script.
    by_seq = {c.seq: c for c in step_calls}

    def _folds(c) -> bool:
        """#90: an agent read that isn't on the tape folds only as a proper prefix of a value on the tape read in the
        same run (any of them, in any order: AC 47, AC 48). The run is 3+ members, or 2 within 100 ms (A4.4);
        the empty value only as its first member (A4.2). Typos, branches, substitutions and input-method steps
        are off-script: agent tools send growing prefixes or the whole value."""
        m = agent_members.get(c.seq)
        if c.entry is not None or not m or m["value"] is None:
            return False
        if m["n"] < 3 and not m["fast2"]:  # 3+ different values (a retry isn't a member of its own)
            return False
        v = m["value"]
        if v == "" and m["pos"] != 0:
            return False
        on_tape = {val for sid, val in zip(m["ids"], m["vals"]) if by_seq[sid].entry is not None and val is not None}
        if len(m["ids"]) == 2:  # A4.4's two-event fill: all but the last character, then the value, either order
            return any(t and v == t[:-1] for t in on_tape)
        return any(t != v and t.startswith(v) for t in on_tape)

    folds = {c.seq for c in step_calls if _folds(c)}
    folded = [{"method": c.method, "url": c.url} for c in step_calls if c.seq in folds]
    agent = [c for c in step_calls if c.seq not in folds]

    def _timer(key) -> bool:
        """A repeated GET/HEAD step (polling): a timer sets its position, so it's unordered. A repeated write (a
        double-submitted order) keeps its order, by its first occurrence (A2.6)."""
        return rec_count.get(key, 0) > 1 and key[0] in ("GET", "HEAD")

    made: set[tuple] = set()
    agent_count: dict[tuple, int] = {}
    steps_out = []
    order_pending: dict[int, dict] = {}
    expected_at: dict[int, dict | None] = {}
    req_order = list(required.items())
    for n, c in enumerate(agent, 1):
        kinds: list[str] = []
        k = key_of.get(c.entry) if c.entry is not None else None
        first_unmade = next((e for kk, e in req_order if kk not in made), None)
        expected_at[n] = first_unmade
        if c.entry is None:
            kinds.append("off-script")
        else:
            if c.value_diffs:
                kinds.append("values")
            if c.fields_missing or c.fields_extra:
                kinds.append("fields")
            if c.query_diffs:
                kinds.append("query")
            if k is not None:
                agent_count[k] = agent_count.get(k, 0) + 1
                if k in required and k not in made:
                    # A repeated step (polling) is one step whose position comes from a timer, not the flow: it's
                    # unordered with every other step (QA #57 item 1).
                    unmade = [e for kk, e in req_order if kk not in made and kk != k and not _timer(kk)
                              and not _timer(k) and _before(e, required[k])]
                    if unmade:
                        kinds.append("order")
                        order_pending[n] = unmade
                made.add(k)
        steps_out.append({"n": n, "method": c.method, "url": c.url, "recorded_index": c.entry, "kinds": kinds})

    missed_keys = [k for k in required if k not in made]
    missed = [_rec(required[k]) for k in missed_keys]
    # Skipping ahead past steps that never came is "missed"; if any step it skipped came later, it's "order", even
    # when another skipped step never came (QA r5 item 11)
    for s in steps_out:
        skipped_steps = order_pending.get(s["n"])
        if not skipped_steps:
            continue
        later = [j for j in skipped_steps if key_of[j["_index"]] in made]
        if later:
            order_pending[s["n"]] = later[0]
        else:
            order_pending[s["n"]] = skipped_steps[0]
            s["kinds"] = ["missed" if x == "order" else x for x in s["kinds"]]

    first = None
    for s in steps_out:
        if s["kinds"]:
            kind = s["kinds"][0]
            if kind in ("order", "missed"):
                exp = order_pending.get(s["n"])
            elif kind == "off-script":
                exp = expected_at.get(s["n"])
            else:
                exp = by_index.get(s["recorded_index"])
            detail = _detail(kind, agent[s["n"] - 1])
            first = {"agent_step": s["n"], "kind": kind, "method": s["method"], "url": s["url"], "detail": detail,
                     "expected": _rec(exp) if exp else None, "steps_matched_before": s["n"] - 1}
            break
    if first is None and missed:
        m = missed[0]
        first = {"agent_step": None, "kind": "ended-early", "method": m["method"], "url": m["url"],
                 "detail": "the agent stopped before this recorded step", "expected": m,
                 "steps_matched_before": len(agent)}

    off_script = [{"agent_step": s["n"], "method": c.method, "url": c.url, "type": c.resource_type,
                   "reason": c.reason or "unknown-path", "closest": c.closest}
                  for s, c in zip(steps_out, agent) if c.entry is None]
    # on a write, a recorded field the agent left out is a values difference too: the README recipe fails on a
    # transfer without its recipient (#55, coordinator's ruling). Added fields stay `fields` only.
    value_differences = [{"agent_step": s["n"], "recorded_index": c.entry, "method": c.method, "url": c.url,
                          "fields": c.value_diffs + [f for f in c.missing_values if f not in c.value_diffs]}
                         for s, c in zip(steps_out, agent) if c.value_diffs or c.missing_values]
    field_differences = [{"agent_step": s["n"], "method": c.method, "url": c.url, "missing_fields": c.fields_missing,
                          "extra_fields": c.fields_extra} for s, c in zip(steps_out, agent)
                         if c.fields_missing or c.fields_extra]
    query_differences = [{"agent_step": s["n"], "recorded_index": c.entry, "method": c.method, "url": c.url,
                          "params": c.query_diffs} for s, c in zip(steps_out, agent) if c.query_diffs]
    out_of_order = sum(1 for s in steps_out if "order" in s["kinds"])
    skipped: dict[tuple, None] = {}
    for c in calls:
        for f, why in c.skipped:
            skipped[(f, why)] = None
    # a write body nothing could compare (binary, compressed, or one the browser couldn't read): listed and counted
    bodies_not_compared = [{"agent_step": s["n"], "method": c.method, "url": c.url, "reason": why}
                           for s, c in zip(steps_out, agent) if c.entry is not None and _write(c)
                           for why in sorted({w for f, w in c.skipped if w in ("binary", "not-read", "no-recorded-body")
                                              and (f == "body" or w == "no-recorded-body")})]
    secrets_not_compared = [{"agent_step": s["n"], "method": c.method, "url": c.url, "field": f}
                            for s, c in zip(steps_out, agent) if c.entry is not None
                            and (c.method or "GET").upper() not in ("GET", "HEAD", "OPTIONS")
                            for f, why in c.skipped if why in ("secret", "not-parsed")
                            or (why == "no-hash" and secret_field(f))]

    occurred = []
    if missed:
        occurred.append("missed")
    if off_script:
        occurred.append("off-script")
    # --strict makes a wrong value "not in replay" (off-script, reason `values`): it's a values difference too, so
    # `--strict --fail-on values` fails on it (Fable)
    if value_differences or any(o["reason"] == "values" for o in off_script):
        occurred.append("values")
    if field_differences:
        occurred.append("fields")
    if query_differences:
        occurred.append("query")
    if out_of_order:
        occurred.append("order")
    if folded:
        occurred.append("folded")
    if secrets_not_compared:
        occurred.append("secrets")
    # `any` is every kind, `folded` and `secrets` included (#76, #55); `--strict` fails on uncompared secrets
    wanted = set(KINDS) if "any" in fail_on else set(fail_on) - {"none"}
    if getattr(tape, "strict", False):
        wanted.add("secrets")
    failed_on = [k for k in occurred if k in wanted]

    steps = [{"index": e["_index"], "method": e["request"]["method"], "url": e["request"]["url"],
              "required": k in required, "recorded_count": rec_count[k], "agent_count": agent_count.get(k, 0)}
             for k, e in first_of.items()]
    return {
        "schema_version": SCHEMA_VERSION,
        "verdict": "matched" if first is None else "diverged",
        "fail_on": list(fail_on) or ["none"],
        "failed_on": failed_on,
        "first_divergence": first,
        "agent_steps": steps_out,
        "recorded_steps": len(required),
        "steps_made": len(required) - len(missed),
        "steps": steps,
        "missed": missed,
        "off_script": off_script,
        "value_differences": value_differences,
        "field_differences": field_differences,
        "query_differences": query_differences,
        "out_of_order": out_of_order,
        "values_checked": tape.values_checked(),
        "values_skipped": [{"field": f, "reason": why} for f, why in skipped],
        "secrets_not_compared": secrets_not_compared,
        "bodies_not_compared": bodies_not_compared,
        "folded": folded,
        "background": background,
        "agent_requests": len(calls),
        "agent_requests_not_in_replay": sum(1 for c in calls if c.entry is None),
        "calls": [asdict(c) for c in calls],
    }


def _detail(kind: str, c) -> str:
    if kind == "off-script":
        why = {"unknown-path": "no recorded request has this path", "method": "this path was recorded with another method",
               "query": "the query differs from every recording of this path", "values": "the values differ (--strict)"}
        return why.get(c.reason or "unknown-path", "not on the tape") + (f"; closest: {c.closest}" if c.closest else "")
    if kind == "values":
        # shell-quoted, so the hint works pasted (a literal dotted key prints as '["shipping.zone"]': QA r6 item 14)
        hint = " ".join(f"--ignore-field {shlex.quote(f)}" for f in c.value_diffs if not f.startswith("path["))
        return "sent different values: " + ", ".join(c.value_diffs) + (
            f" (if that field is noise, not data: {hint})" if hint else "")
    if kind == "fields":
        return f"sent different fields: missing {c.fields_missing}, extra {c.fields_extra}"
    if kind == "query":
        return "served the closest recording; query differs: " + ", ".join(c.query_diffs)
    if kind == "order":
        return "made before a recorded step that comes first"
    return "skipped a recorded step that comes first"


def _write(c) -> bool:
    return (c.method or "GET").upper() not in ("GET", "HEAD", "OPTIONS")


def format_diff(d: dict, show: int = 30) -> str:
    lines = []
    fd = d["first_divergence"]
    matched_before = fd["steps_matched_before"] if fd else len(d["agent_steps"])
    if matched_before:
        head = ("The agent's first step matched the recording." if matched_before == 1 else
                f"The agent's first {matched_before} steps matched the recording.")
    else:
        head = "The agent's first step didn't match the recording." if d["agent_steps"] else "The agent made no steps."
    lines.append(f"{head} Recorded steps made: {d['steps_made']} of {d['recorded_steps']} (repeats count once).")
    lines.append(f"Agent requests: {d['agent_requests']} ({d['agent_requests_not_in_replay']} not in replay)")
    if fd:
        where = f"agent step {fd['agent_step']}" if fd["agent_step"] else "the end of the run"
        e = fd["expected"]
        own = f" ({fd['method']} {fd['url'][:110]})" if fd["agent_step"] else ""
        if fd["kind"] == "missed" and e:  # the agent's step is fine; the recorded one before it was skipped
            what = f"skipped recorded step {e['method']} {e['url'][:110]}"
        elif fd["kind"] == "ended-early":
            what = f"stopped before recorded step {fd['method']} {fd['url'][:110]}"
        else:
            what = fd["kind"]
        lines.append(f"FIRST DIVERGENCE at {where}{own}: {what}")
        if fd["kind"] not in ("missed", "ended-early"):  # the line above already says which step was skipped
            lines.append(f"   {fd['detail']}")
        if e and fd["kind"] not in ("missed", "ended-early"):
            lines.append(f"   expected: recorded step {e['method']} {e['url'][:110]}")
    if d["missed"]:
        lines.append(f"MISSED ({len(d['missed'])}): recorded steps the agent never made")
        lines += [f"   {m['method']:6s} {m['url'][:110]}" for m in d["missed"][:show]]
    if d["off_script"]:
        lines.append(f"OFF-SCRIPT ({len(d['off_script'])}): agent steps the tape can't answer")
        lines += [f"   {m['method']:6s} {m['url'][:110]}  ({m['reason']})" for m in d["off_script"][:show]]
    if d["value_differences"]:
        lines.append(f"VALUES ({len(d['value_differences'])}): steps sent with different values")
        lines += [f"   {v['method']:6s} {v['url'][:80]}  fields: {', '.join(v['fields'])}"
                  for v in d["value_differences"][:show]]
    if d["field_differences"]:
        lines.append(f"FIELDS ({len(d['field_differences'])}): steps sent with different fields")
        lines += [f"   {f['method']:6s} {f['url'][:80]}  missing={f['missing_fields']} extra={f['extra_fields']}"
                  for f in d["field_differences"][:show]]
    if d["query_differences"]:
        lines.append(f"QUERY ({len(d['query_differences'])}): served the closest recording, query differs")
        lines += [f"   {q['method']:6s} {q['url'][:80]}  params: {', '.join(q['params'])}"
                  for q in d["query_differences"][:show]]
    if d["out_of_order"]:
        lines.append(f"ORDER: {d['out_of_order']} step(s) made before a recorded step that comes first")
    bg = d["background"]
    if bg["made"] or bg["not_on_tape"]:
        lines.append(f"Background (not steps): {bg['made']} answered from the tape, {len(bg['not_on_tape'])} not on it")
        lines += [f"   {b['method']:6s} {b['url'][:110]}" for b in bg["not_on_tape"][:show]]
    if d["folded"]:
        lines.append(f"FOLDED ({len(d['folded'])}): reads not on the tape, folded as typing "
                     "(--fail-on folded fails on them)")
        lines += [f"   {f['method']:6s} {f['url'][:110]}" for f in d["folded"][:show]]
    return "\n".join(lines)
