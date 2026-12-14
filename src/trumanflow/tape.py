"""A tape is a standard HAR 1.2 file, optionally next to a `trumanflow.json` sidecar.

`Tape.match()` picks the recorded response for a live request:
* the same method, origin and path. A path segment redaction rewrote matches any value, compared by hash;
* the same query: every parameter that isn't ignored or generated must match by name and value, in any order.
  Otherwise the request is "not in replay" with reason `query`, unless `loose_query`;
* among those, the entry whose body values match best (by keyed hash on a redacted tape). A value difference
  is still served the closest answer and reported, unless `strict`;
* repeats replay in order: the n-th identical request gets the n-th recorded answer, then the last one again.

A request that isn't on the tape gets a 404 "not in replay", or a 204 if it's background (a beacon).
"""

from __future__ import annotations

import base64
import datetime as dt
import functools
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from decimal import Decimal
from urllib.parse import parse_qsl, unquote, urlsplit

from .har import body_bytes, load_har
from .values import (
    PLACEHOLDER_RE,
    SEAL_NOTE,
    _flatten,
    annotate,
    body_file_values,
    body_files,
    body_layout,
    body_values,
    canonical,
    effective_method,
    field_name,
    generated_by_name,
    has_duplicate_keys,
    has_tape_metadata,
    ignored,
    inside,
    key_candidates,
    keyed_hash,
    norm_path,
    query_layout,
    query_values,
    repeated_names,
    repeated_query_names,
    seal_ok,
    secret_field,
    strip_sealed,
    wire_forms,
)

DROP_RESPONSE_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive",
                         "alt-svc", "strict-transport-security"}
STEP_TYPES = {"Document", "XHR", "Fetch", "EventSource", "document", "xhr", "fetch", "eventsource"}
MAX_LATENCY = 10.0


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


def body_fields(text: str | None, mime: str = "") -> dict | None:
    """Kept for callers of 0.1 drafts: body field path -> value."""
    return body_values(text, mime)


def started_epoch(e: dict) -> float | None:
    s = e.get("startedDateTime")
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def is_background(e: dict, bg: re.Pattern | None = None) -> bool:
    """Beacons and requests only NetLog saw are background: never a step, and answered with 204 if missing."""
    return (e.get("_resourceType") in ("Ping", "ping") or e.get("_tfFrom") == "netlog" or bool(e.get("_tfBackground"))
            or bool(bg and bg.search(e["request"]["url"])))


def is_step(e: dict, bg: re.Pattern | None = None) -> bool:
    """A request that matters for the agent's path: pages, API calls and anything that is not a plain GET of an
    asset. Background requests (beacons) are never steps."""
    req = e.get("request", {})
    if is_background(e, bg) or e.get("_resourceType") == "WebSocket":
        return False
    rt = e.get("_resourceType")
    if req.get("method", "GET") not in ("GET", "HEAD", "OPTIONS"):
        return True
    if rt:
        return rt in STEP_TYPES
    mime = (e.get("response", {}).get("content", {}).get("mimeType") or "").lower()
    return "html" in mime or "json" in mime


def recorded_body(e: dict) -> dict | None:
    """The recorded request's body values as on the tape (placeholders on a redacted tape); None when unknown,
    e.g. a beacon recovered from NetLog, which logs a body's size but not its bytes."""
    post = e["request"].get("postData")
    if not post:
        # unknown only for a request found in the NetLog, which logs a body's size but not its bytes; any other write
        # without postData has no body, whatever bodySize says (review bug 1, QA r10_20)
        # or one the recorder marked as having a body Chrome couldn't give it (sealed, like every field)
        size = e["request"].get("bodySize")  # a number by value: 1 and 1.0 seal the same, so they mean the same (N8)
        netlog = e.get("_tfFrom") == "netlog" and isinstance(size, (int, float)) and not isinstance(size, bool) \
            and size > 0
        return None if netlog or e.get("_tfBodyUnread") is True else {}
    if post.get("text") is None and post.get("params"):
        return {p.get("name", ""): p.get("value", "") for p in post["params"]}
    return body_values(post.get("text"), post.get("mimeType", ""))


recorded_fields = recorded_body  # older name


def har_for(path: str) -> str:
    """The HAR of a tape: `tape.har` in a folder, or the folder's one .har file, or the file itself."""
    if os.path.isdir(path):
        p = os.path.join(path, "tape.har")
        if os.path.exists(p):
            return p
        hars = [n for n in os.listdir(path) if n.endswith(".har")]
        if len(hars) != 1:
            raise FileNotFoundError(f"no tape.har in {path}")
        return os.path.join(path, hars[0])
    return path


def load_sidecar(side: str | None) -> dict:
    """A trumanflow.json as a dict ({} for none); one that isn't a JSON object is an input error."""
    if not side:
        return {}
    with open(side, encoding="utf-8") as f:
        meta = json.load(f)
    if not isinstance(meta, dict):
        raise ValueError(f"{side} isn't a JSON object")
    for f, ok in _SIDE_TYPES:  # a wrong type is an input error for every command (QA r8 N12, r11 review)
        if f in meta and meta[f] is not None and not ok(meta[f]):
            raise ValueError(f"{side}: {f} has the wrong type ({type(meta[f]).__name__})")
    return meta


_SIDE_TYPES = (("tape_id", lambda v: isinstance(v, str)), ("start_url", lambda v: isinstance(v, str)),
               ("hash_secrets", lambda v: isinstance(v, bool)), ("seal", lambda v: isinstance(v, dict)),
               ("keep_fields", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)),
               ("redact_fields", lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)),
               ("completeness", lambda v: isinstance(v, dict)))


def sidecar_for(path: str) -> str | None:
    """The trumanflow.json that belongs to a tape: in a tape folder, or beside a HAR file passed by path. Every
    command that takes a tape finds it the same way, so `<folder>/tape.har` behaves like `<folder>` (QA r11_20)."""
    if os.path.isdir(path):
        p = os.path.join(path, "trumanflow.json")
        if os.path.isfile(p):
            return p
        try:  # a folder whose tape.har is a link: the sidecar beside the HAR it points to (r13 review)
            path = har_for(path)
        except FileNotFoundError:
            return None
        p = os.path.join(os.path.dirname(os.path.realpath(path)), "trumanflow.json")
        return p if os.path.isfile(p) else None
    # beside the path as given first (a tape folder whose tape.har is a link), then beside the file a link points to
    for d in (os.path.dirname(os.path.abspath(path)), os.path.dirname(os.path.realpath(path))):
        p = os.path.join(d, "trumanflow.json")
        if os.path.isfile(p):
            return p
    return None


# sidecar fields only trumanflow's record and redact write
_SIDE_TRACE_FIELDS = frozenset({"seal", "tape_id", "schema_version", "values_hashed", "redacted", "hash_secrets",
                                "keep_fields", "redact_fields", "scan"})


def _side_trace(meta) -> bool:
    return isinstance(meta, dict) and bool(_SIDE_TRACE_FIELDS & set(meta))


def _segment_matches(a: str, r: str) -> bool:
    """An agent's path segment against a recorded one: equal, or the recorded one holds placeholders (all of it, or
    part: `cart;jsessionid=<placeholder>`, N10) and the rest matches."""
    if a == r:
        return True
    if PLACEHOLDER_RE.fullmatch(r):
        return True
    if not PLACEHOLDER_RE.search(r):
        return False
    # each hidden value is one value: it can't take in another matrix parameter (`;admin=1`) or a query part
    parts = _PH_UNIT.split(r)
    pat = "".join(r"[^/;?#&=,]+" if _PH_UNIT.fullmatch(p) else re.escape(p) for p in parts)
    return bool(re.fullmatch(pat, a) or re.fullmatch(pat, unquote(a)))


# a placeholder as it stands in a path, an email one with its domain (`tfredacted-email-1@redacted.invalid`)
_PH_UNIT = re.compile(r"(tfredacted-[a-z]+-\d+(?:@redacted\.invalid)?)")


def _index_spans(path: str) -> list[tuple[int, int, int]]:
    """Array indexes in a body path as (start, end, index), skipping quoted literal keys (`["a[0]"]`)."""
    out, i = [], 0
    while i < len(path):
        if path.startswith('["', i):
            j = i + 2
            while j < len(path) and not (path[j] == '"' and path[j - 1] != "\\"):
                j += 1
            i = j + 2
            continue
        if path[i] == "[":
            m = re.match(r"\[(\d+)\]", path[i:])
            if m:
                out.append((i, i + m.end(), int(m.group(1))))
                i += m.end()
                continue
        i += 1
    return out


def _elements(paths, values) -> dict[str, dict[int, dict[str, object]]]:
    """Per array (its prefix, with every parent index kept): element index -> {suffix: value}."""
    arrays: dict[str, dict[int, dict[str, object]]] = {}
    for p in paths:
        for a, b, k in _index_spans(p):
            arrays.setdefault(p[:a], {}).setdefault(k, {})[p[b:]] = values[p]
    return arrays


def _empty_shift(rec_b: dict, agent_b: dict, r_org: dict, a_org: dict) -> tuple[list, set]:
    """Where the agent sent fewer elements and the recording's extra ones are wholly empty (`[null, "x"]` sent as
    `["x"]`, `tag=&tag=x` sent as `tag=x`): (agent path, recorded path) pairs lining the agent's elements up with the
    recorded non-empty ones, in order, within one array only, and every path involved (Review)."""
    pairs, shifted = [], set()
    if True:  # forms and multipart: only a name repeated (`tag`, `tag[1]`); explicit `a[0]`/`a[1]` keys never shift
        rg: dict[str, list] = {}
        ag: dict[str, list] = {}
        for p in rec_b:
            if p in r_org:
                rg.setdefault(r_org[p], []).append(p)
        for p in agent_b:
            if p in a_org:
                ag.setdefault(a_org[p], []).append(p)

        def idx(p):
            m = re.search(r"\[(\d+)\]$", p)
            return int(m.group(1)) if m else 0
        for g, rps in rg.items():
            rps, aps = sorted(rps, key=idx), sorted(ag.get(g, []), key=idx)
            if len(rps) > 1 and 0 < len(aps) < len(rps) and any(_empty(rec_b[p]) for p in rps):
                kept = [p for p in rps if not _empty(rec_b[p])]
                if len(kept) == len(aps):
                    pairs += list(zip(aps, kept))
                    shifted |= set(rps) | set(aps)
        return pairs, shifted
    return pairs, shifted


class _Tok:
    __slots__ = ("i",)

    def __init__(self, i: int):
        self.i = i


_DROP = object()


def _tokenize(obj, leaves: list):
    if isinstance(obj, dict) and obj:
        return {k: _tokenize(v, leaves) for k, v in obj.items()}
    if isinstance(obj, list) and obj:
        return [_tokenize(v, leaves) for v in obj]
    leaves.append(obj)
    return _Tok(len(leaves) - 1)


def _prune(t, leaves: list, keep):
    if isinstance(t, dict):
        out = {k: v for k, v in ((k, _prune(v, leaves, keep)) for k, v in t.items()) if v is not _DROP}
        return out if out else _DROP
    if isinstance(t, list):
        out = [v for v in (_prune(v, leaves, keep) for v in t) if v is not _DROP]
        return out if out else _DROP
    return _DROP if _empty(leaves[t.i]) and not keep(t) else t


def _pruned_paths(text: str, drop_only_where: dict | None = None) -> dict:
    """A JSON body with every empty value (`null`, `""`, `[]`, `{}`) removed, recursively, as a client that drops
    empty fields would send it: pruned path -> (original path, value). The original path keeps the keyed-hash lookup
    on the recorded side (#55 refined ruling, review)."""
    leaves: list = []
    tokens = _tokenize(json.loads(text, parse_float=Decimal), leaves)
    flat: dict = {}
    _flatten(tokens, "", flat)
    original = {id(t): p for p, t in flat.items()}
    lengths = _array_lengths(drop_only_where) if drop_only_where is not None else {}
    dropped = _dropped_arrays(drop_only_where) if drop_only_where is not None else frozenset()
    if len(original) != len(leaves):
        raise KeyError("two keys share a path")  # keys that normalise to one name: no pruned view (Review)

    def keep(t):  # the agent's side: an empty value is kept where the recording has a real value at that path, so a
        # value moved to another position still differs (Review); everywhere else it's dropped like the recording's
        if drop_only_where is None:
            return False
        path = original[id(t)]
        if _past_end(path, lengths, dropped):  # a member the recording's array didn't have: kept whole (#56)
            return True
        rv = drop_only_where.get(path, _DROP)
        if rv is not _DROP:
            return not _empty(rv)
        spans = _index_spans(path)  # not on the recording: an extra array member counts, an extra empty key doesn't
        return bool(spans) and spans[-1][1] == len(path)
    pruned = _prune(tokens, leaves, keep)
    out: dict = {}
    if pruned is not _DROP:
        _flatten(pruned, "", out)
    return {p: (original[id(t)], leaves[t.i]) for p, t in out.items()}


def _array_lengths(rec_b: dict) -> dict[str, int]:
    """How many members each recorded array has (prefix with parent indexes kept); a recorded `[]` has none."""
    out = {prefix: max(els) + 1 for prefix, els in _elements(rec_b, rec_b).items()}
    out.update({p: 0 for p, v in rec_b.items() if v == [] and isinstance(v, list)})
    return out


def _past_end(path: str, lengths: dict[str, int], dropped: frozenset = frozenset()) -> bool:
    """`path` sits in an array member at an index the recording's array didn't reach. Inside an array whose recorded
    members include a wholly empty one (`dropped`), the agent's inner indexes may be shifted, so arrays below it
    aren't judged here (Review)."""
    for a, _b, k in _index_spans(path):
        prefix = path[:a]
        if prefix in lengths and k >= lengths[prefix]:
            return True
        if prefix in dropped:
            return False
    return False


def _dropped_arrays(rec_b: dict) -> frozenset:
    """Recorded arrays with a wholly empty member, which an omitempty agent leaves out (shifting what follows)."""
    return frozenset(prefix for prefix, els in _elements(rec_b, rec_b).items()
                     if any(all(_empty(v) for v in el.values()) for el in els.values()))


def _json_text(text: str | None) -> bool:
    if not text or not text.lstrip().startswith(("{", "[")):
        return False
    try:
        json.loads(text)
        return True
    except (ValueError, RecursionError):
        return False


def _empty(v) -> bool:
    """A recorded value that a client may leave out instead of sending: null, "", [] or {}."""
    return v is None or (isinstance(v, (str, list, dict)) and len(v) == 0)


def _norm_body(text: str | None) -> str:
    """A whole body as compared: line endings and surrounding whitespace don't count (Review: CRLF vs LF)."""
    return (text or "").replace("\r\n", "\n").lstrip("\ufeff").strip()


# values that can't be a secret: a typed secret's field holding one is a setting, and is compared
_CHOICES = frozenset({"true", "false", "on", "off", "yes", "no", "null", "none", ""})


def _absorb(segs: list[str], rs: list[str], limit: int = 512):
    """An agent's path against a recorded one with fewer segments: a hidden value can hold `/` (a token `Abc/Def` in
    `/files/<token>/view`), so a segment that is wholly a placeholder may take several of the agent's segments,
    joined back with `/`; the rest must match one to one. Yields each way to line them up (at most `limit`), as
    the agent's segments lined up with the recorded ones (QA r14_48). Which one counts is decided by the keyed
    hashes (`Tape._absorbed`)."""
    extra = len(segs) - len(rs)
    if extra <= 0 or extra > 16 or len(rs) > 128 or not any(PLACEHOLDER_RE.fullmatch(r) for r in rs):
        return  # a path that deep isn't a recorded route (Review: recursion at ~500 segments)
    whole = [bool(PLACEHOLDER_RE.fullmatch(r)) for r in rs]

    @functools.cache
    def can(i: int, j: int) -> bool:  # rs[i:] can take segs[j:] (memoised: no exponential search, review J)
        left = (len(segs) - j) - (len(rs) - i)
        if i == len(rs):
            return j == len(segs)
        if left < 0 or j >= len(segs):
            return False
        if whole[i]:
            return any(all(segs[j:j + n]) and can(i + 1, j + n) for n in range(1, left + 2))
        return _segment_matches(segs[j], rs[i]) and can(i + 1, j + 1)

    found = 0

    def go(i: int, j: int, acc: list[str]):
        nonlocal found
        if found >= limit:
            return
        if i == len(rs):
            found += 1
            yield list(acc)
            return
        spans = range(1, (len(segs) - j) - (len(rs) - i) + 2) if whole[i] else (1,)
        for n in spans:
            if (all(segs[j:j + n]) if whole[i] else _segment_matches(segs[j], rs[i])) and can(i + 1, j + n):
                acc.append("/".join(segs[j:j + n]))
                yield from go(i + 1, j + n, acc)
                acc.pop()
    if can(0, 0):
        yield from go(0, 0, [])


def _path_segments(url: str) -> list[str]:
    return norm_path(urlsplit(url).path or "/").split("/")


@dataclass
class Response:
    status: int
    status_text: str
    headers: list[tuple[str, str]]
    body: bytes
    entry_index: int
    latency: float = 0.0


@dataclass
class Call:
    seq: int
    t: float
    method: str
    url: str
    resource_type: str | None
    entry: int | None
    status: int
    fields: list[str] = field(default_factory=list)
    via: str = "browser"
    reason: str | None = None  # why it's not in replay: unknown-path, method, query, values
    closest: str | None = None
    value_diffs: list[str] = field(default_factory=list)
    fields_missing: list[str] = field(default_factory=list)
    fields_extra: list[str] = field(default_factory=list)
    skipped: list[list[str]] = field(default_factory=list)  # [field, reason]
    missing_values: list[str] = field(default_factory=list)  # omitted write fields that count as values (#55)
    query_diffs: list[str] = field(default_factory=list)
    background: bool = False


@dataclass
class _Eval:
    e: dict
    query_ok: bool
    query_equal: int
    query_diffs: list[str]
    value_diffs: list[str]
    fields_missing: list[str]
    fields_extra: list[str]
    skipped: list[tuple[str, str]]
    missing_values: list[str] = field(default_factory=list)


class Tape:
    def __init__(self, har: dict, base_dir: str = ".", strict: bool = False, ignore_params: tuple = (),
                 ignore_fields: tuple = (), loose_query: bool = False, background: str | None = None,
                 key: bytes | None = None, hash_secrets: bool | None = None, latency: str = "none",
                 safe_url=None):
        self.har = har
        self.base_dir = base_dir
        self.strict = strict
        self.ignore = wire_forms(ignore_params) | wire_forms(ignore_fields)  # `user[notes]` as the form writes it
        self.loose_query = loose_query
        self.bg = re.compile(background) if background else None
        self.key = key
        self.key_reason = ""
        self.latency = latency
        self.safe_url = safe_url or (lambda u: u)
        # The agent's raw URLs, in memory only: typing chains are built from raw values (A5.1), and the call log,
        # which the report prints, keeps the masked URL
        self.raw_urls: dict[int, str] = {}
        self.seal = "none"  # A7.1: "ok", "broken", "unchecked" (no key), or "none" (no trumanflow metadata)
        self.redacted = bool(har["log"].get("_trumanflowRedacted"))
        self.entries = har["log"]["entries"]
        if not has_tape_metadata(har) and not har["log"].get("_tfUnsealed"):
            # a HAR from elsewhere: find its generated values now. A trumanflow tape's were decided when it was
            # recorded or redacted, and sealed; never again from response text, which the seal doesn't cover (N5)
            annotate(har)
        self.meta: dict = {}
        self.hash_secrets = bool(hash_secrets)
        self.index: dict[tuple, list[dict]] = {}
        self.wild: dict[tuple, list[dict]] = {}  # entries whose path has a rewritten (placeholder) segment
        self.wild_any: dict[tuple, list[dict]] = {}  # entries with a whole-placeholder segment, any length (r14_48)
        self.paths: set[tuple] = set()
        # answers follow the recording's times, not the HAR array's order (QA r8 N7: the seal leaves order free)
        for e in sorted(self.entries, key=lambda x: (started_epoch(x) or 0, x.get("_index") or 0)):
            if e.get("_resourceType") == "WebSocket" or not e.get("response", {}).get("status"):
                continue
            m, u = effective_method(e["request"]["method"], e["request"].get("headers")), e["request"]["url"]
            k = self._key(m, u)
            self.index.setdefault(k, []).append(e)
            self.paths.add(k[1:])
            if any(PLACEHOLDER_RE.search(s) for s in _path_segments(u)):  # a whole segment or part of one (N10)
                self.wild.setdefault((k[0], k[1], len(_path_segments(u))), []).append(e)
                if any(PLACEHOLDER_RE.fullmatch(s) for s in _path_segments(u)):
                    self.wild_any.setdefault((k[0], k[1]), []).append(e)
        self.served: dict[int, int] = {}
        self._rec_cache: dict[int, tuple] = {}
        self._agent_ctx: tuple | None = None
        # Entries a later typing step continues (a chain's keystrokes), from the chain marks: when values can't
        # tell candidates apart (no hash), the agent's value is served by where the typing ended (QA r6 item 8)
        self.typed_past: set = set()
        for e in self.entries:
            ch = e.get("_tfChain")
            for link in (ch.get("links") or []) if isinstance(ch, dict) else []:
                # a step on an ignored parameter (a cursor under --ignore-param) isn't typing: those reads are
                # repeats, served in recorded order (QA r7 lead 11)
                # nor is one on a generated parameter (a cache-buster): those reads are repeats too (QA r8 T3)
                vol = set(((e.get("_tfVolatile") or {}).get("query")) or [])
                if isinstance(link, list) and len(link) == 2 and isinstance(link[1], dict) and any(
                        r == "t" and not ignored(p, self.ignore, repeated_names(e["request"]["url"])) and p not in vol
                        and not generated_by_name(p, kind="query", repeats=repeated_names(e["request"]["url"]))
                        for p, r in link[1].items()):
                    self.typed_past.add(link[0])
        self.calls: list[Call] = []
        self._lock = threading.Lock()
        self.origins = sorted({origin_of(e["request"]["url"]) for e in self.entries
                               if e["request"]["url"].startswith("http")})

    @classmethod
    def load(cls, path: str, key_file: str | None = None, **kw) -> Tape:
        meta = {}
        sidecar = False
        side = sidecar_for(path)  # the folder's trumanflow.json, or the one beside a .har given by path (r11_20)
        if side:
            sidecar = True
            meta = load_sidecar(side)
        har_path = har_for(path)
        side_name = side or os.path.join(path, "trumanflow.json")
        if not isinstance(meta, dict):
            raise ValueError(f"{side_name} isn't a JSON object")
        for f, types in (("tape_id", (str, type(None))), ("start_url", (str, type(None))),
                         ("hash_secrets", (bool, type(None))), ("seal", (dict, type(None))),
                         ("keep_fields", (list, type(None))), ("redact_fields", (list, type(None)))):
            if f in meta and not isinstance(meta[f], types):  # QA r8 N12: a wrong type is an input error (AC 20)
                raise ValueError(f"{side_name}: {f} has the wrong type ({type(meta[f]).__name__})")
        if kw.get("hash_secrets") is None:
            kw["hash_secrets"] = bool(meta.get("hash_secrets"))
        har = load_har(har_path)
        # A7.1: check the seal before anything reads the metadata. trumanflow trusts only metadata it wrote itself.
        # A bare tape.har names its own tape id, so its default key is found too (QA r8 N8)
        tape_id = meta.get("tape_id") or (har["log"].get("_tfTapeId") if isinstance(har["log"].get("_tfTapeId"), str)
                                          else None)
        cands, reason = key_candidates(tape_id, key_file)
        key = cands[0][0] if cands else None
        if cands:
            reason = cands[0][1]
        state = "none"
        # A trumanflow.json that trumanflow wrote is a trace too, beside a tape folder's HAR or a bare tape.har given
        # by path: stripping the HAR bare (and the sidecar's seal) can't skip the seal (QA r10_60, review). The fields
        # only trumanflow's own record/redact write count; a plain HAR's sidecar (start_url, completeness) doesn't
        # (QA r8_133).
        side_trace = sidecar and _side_trace(meta)
        if has_tape_metadata(har) or side_trace:
            if key is None:
                state = "unchecked"
            elif (good := next(((k, w) for k, w in cands if seal_ok(k, har, meta, sidecar=sidecar)), None)) is not None:
                key, reason = good  # the key that verifies the seal is the tape's; its value hashes are compared with it
                state = "ok"
                kw["hash_secrets"] = bool(har["log"].get("_tfHashSecrets"))  # the sealed value, not the sidecar's
            else:
                state = "broken"
                strip_sealed(har)  # nothing folds, nothing is generated by mark, no value is compared
                har["log"]["_tfUnsealed"] = True  # and nothing is worked out again from the edited data
                kw["hash_secrets"] = False
        if state != "broken":  # only the seal check turns the tape's checks off, never a flag in the file
            har["log"].pop("_tfUnsealed", None)
        t = cls(har, os.path.dirname(os.path.realpath(har_path)), **kw)  # attachments beside the real HAR (r13 review)
        t.meta = meta
        t.seal = state
        t.key, t.key_reason = key, reason
        return t

    # ---- values ---------------------------------------------------------------------------------------------
    def hashed_fields(self) -> int:
        return sum(len(v) for e in self.entries for v in (e.get("_tfValues") or {}).values())

    def needs_key(self) -> bool:
        """Some value on this tape is hidden (a placeholder) and can only be compared through its keyed hash."""
        if not self.redacted:
            return False
        for e in self.entries:
            hv = e.get("_tfValues") or {}
            if hv.get("path"):
                return True
            q, b = query_values(e["request"]["url"]), recorded_body(e) or {}
            for kind, rec in (("query", q), ("body", b)):
                for p in hv.get(kind) or {}:
                    if isinstance(rec.get(p), str) and PLACEHOLDER_RE.search(rec[p]):
                        return True
        return False

    def unhashed_values(self) -> int:
        """Hidden (placeholder) values that have no keyed hash, so nothing can compare them: a tape edited by hand,
        or re-redacted without its first key. Secret fields (not hashed by design) and generated values don't count."""
        n = 0
        for e in self.entries:
            hv = e.get("_tfValues") or {}
            vol = e.get("_tfVolatile") or {}
            q, b = query_values(e["request"]["url"]), recorded_body(e) or {}
            for kind, rec in (("query", q), ("body", b)):
                for p, v in rec.items():
                    # a value that is a placeholder in part (an email inside a note) needs its hash too (r13 review)
                    if (isinstance(v, str) and PLACEHOLDER_RE.search(v) and p not in (hv.get(kind) or {})
                            and p not in (vol.get(kind) or [])
                            and not generated_by_name(p, kind=kind, repeats=repeated_names(e["request"]["url"]))
                            and not (secret_field(p) and not self.hash_secrets)):
                        n += 1
            # a path segment holding a hidden value is compared by keyed hash (QA r7 item 1, r11_05): one without
            # its hash (dropped on a reseal with another key) can't be compared, and says so (QA r13_50)
            for i, seg in enumerate(_path_segments(e["request"]["url"])):
                if PLACEHOLDER_RE.search(seg) and str(i) not in (hv.get("path") or {}):
                    n += 1
        return n

    def values_checked(self):
        if self.seal == "broken":
            return {"false": "seal: " + SEAL_NOTE}  # A7.4a: reason `seal`
        if self.redacted:
            missing = self.unhashed_values()
            if missing:
                return {"false": f"{missing} hidden value(s) on this tape have no hash (edited by hand, or redacted "
                                 f"again without the first key), so they can't be compared"}
        if not self.needs_key() or self.key is not None:
            return True
        return {"false": self.key_reason or "no key"}

    def _compare(self, e: dict, kind: str, path: str, agent_v, rec_v) -> str | tuple[str, str]:
        """'eq', 'diff', or ('skip', reason)."""
        vol = (e.get("_tfVolatile") or {}).get(kind) or []
        if kind == "query":
            org = query_layout(e["request"]["url"])[1]
            reps = repeated_names(e["request"]["url"])
        else:
            post = e["request"].get("postData") or {}
            org, reps = body_layout(post.get("text"), post.get("mimeType", ""))[0], frozenset()
        if ignored(path, self.ignore, reps, org):  # --ignore-field tag covers a repeated form `tag[1]` too (3d)
            return ("skip", "ignored")
        # A typed secret first: a password is never "generated", even where an older recording marked it volatile
        # (it looked random), so it's always listed under `secrets_not_compared` on a write (#55 Option B, Product Q1)
        if secret_field(path) and not self.hash_secrets and not isinstance(rec_v, bool) \
                and str(rec_v).strip().lower() not in _CHOICES:  # a form's `true`/`false` too (QA r15_30)
            return ("skip", "secret")  # a true/false under a secret (`otp.verify`) is a setting: compared (Review)
        # Whether a value is generated is decided from the recording (`_tfVolatile`, set at record time), never from
        # the agent's live value: an agent can't make a field generated by sending something random (QA r2 item 1).
        if not secret_field(path) and (
                path in vol or generated_by_name(path, kind=kind, repeats=repeated_names(e["request"]["url"]))):
            return ("skip", "generated")  # never a typed secret, also with --hash-secrets (Review)
        if self.seal == "broken" and kind != "query":
            return ("skip", "seal")  # A7.4a: a broken seal turns off every comparison of the tape's own values
        if isinstance(agent_v, str) and PLACEHOLDER_RE.fullmatch(agent_v):
            return "eq" if agent_v == rec_v else "diff"
        rec_is_placeholder = isinstance(rec_v, str) and bool(PLACEHOLDER_RE.search(rec_v))
        if not rec_is_placeholder:
            return "eq" if canonical(agent_v) == canonical(rec_v) else "diff"
        h = ((e.get("_tfValues") or {}).get(kind) or {}).get(path)
        if h is None:
            return ("skip", "no-hash")  # a hidden value with no hash: listed, and values_checked says so
        if self.key is None:
            return ("skip", "")  # no key: values_checked says so
        return "eq" if keyed_hash(self.key, agent_v) == h else "diff"

    def _rec(self, e: dict) -> tuple:
        """A recorded entry's query values and repeated names, worked out once (matching scores every candidate for
        every request: a 1500-poll tape is 2.25 million evaluations, QA r4 item 5)."""
        c = self._rec_cache.get(id(e))
        if c is None:
            u = e["request"]["url"]
            c = self._rec_cache[id(e)] = (query_values(u), repeated_query_names(u), _path_segments(u))
        return c

    def _align_repeats(self, e: dict, url: str, agent_q: dict, rec_q: dict) -> dict:
        """A repeated query key matches as a multiset (QA r4 item 7): `?tag=blue&tag=red` is the recorded
        `?tag=red&tag=blue`. Each recorded position takes an equal agent value where there is one, by the same
        comparison as any value (hidden values by keyed hash); the rest keep their order."""
        groups = query_layout(url)[2]
        if not groups:
            return agent_q
        rec_groups = query_layout(e["request"]["url"])[2]
        out = dict(agent_q)
        for k, names in groups.items():  # the paths each repeated name is stored under, encoded bases included (3c)
            n = len(names)
            if rec_groups.get(k) != names:
                continue
            if not all(x in agent_q and x in rec_q for x in names):
                continue
            free = [agent_q[x] for x in names]
            picked: list = [None] * n
            for i, x in enumerate(names):
                for j, v in enumerate(free):
                    if v is not None and self._compare(e, "query", x, v, rec_q[x]) == "eq":
                        picked[i], free[j] = v, None
                        break
            rest = iter(v for v in free if v is not None)
            for i, x in enumerate(names):
                out[x] = picked[i] if picked[i] is not None else next(rest)
        return out

    def _evaluate(self, e: dict, url: str, agent_q: dict, agent_b: dict | None, agent_files: list[str],
                  raw_body: str | None = None, agent_origins: dict | None = None,
                  agent_file_vals: dict | None = None, agent_dup: bool = False) -> _Eval:
        skipped: list[tuple[str, str]] = []
        # query
        rec_q = self._rec(e)[0]
        agent_q = self._align_repeats(e, url, agent_q, rec_q)
        qdiff, qeq = [], 0
        vol = (e.get("_tfVolatile") or {}).get("query") or []
        rec_origin, agent_origin = query_layout(e["request"]["url"])[1], query_layout(url)[1]
        both_reps = repeated_names(e["request"]["url"]) | repeated_names(url)
        for name in sorted(set(rec_q) | set(agent_q)):
            if name in agent_q and name in rec_q and rec_origin.get(name) != agent_origin.get(name) \
                    and not ignored(name, self.ignore, both_reps, rec_origin):
                # the same path from different parameters: a repeat's `tag[1]` vs a literal `tag%5B1%5D`, or a literal
                # `variables.id` vs a GraphQL variable (r11 review 3a, 3b)
                qdiff.append(name)
                continue
            if name not in agent_q or name not in rec_q:
                if ignored(name, self.ignore, both_reps, {**agent_origin, **rec_origin}):
                    skipped.append((name, "ignored"))
                elif generated_by_name(name, repeats=repeated_names(e["request"]["url"]) | repeated_names(url)) \
                        or name in vol:
                    skipped.append((name, "generated"))
                else:
                    qdiff.append(name)
                continue
            r = self._compare(e, "query", name, agent_q[name], rec_q[name])
            if r == "diff":
                qdiff.append(name)
            elif r == "eq":
                qeq += 1
            elif isinstance(r, tuple) and r[1]:
                skipped.append((name, r[1]))
        # path segments redaction rewrote
        pdiff = []
        segs = self._agent_ctx[2] if self._agent_ctx and self._agent_ctx[0] == url else _path_segments(url)
        if len(segs) > len(self._rec(e)[2]):
            segs = self._absorbed(e, segs) or segs
        for i, (a, r) in enumerate(zip(segs, self._rec(e)[2])):
            if a != r and PLACEHOLDER_RE.search(r) and not PLACEHOLDER_RE.fullmatch(r):
                # part of the segment was hidden (`/users/<email>/delete`, `cart;jsessionid=<ph>`): compared through
                # the keyed hash of the whole recorded segment when there is one (QA r11_05), else listed as skipped
                h = ((e.get("_tfValues") or {}).get("path") or {}).get(str(i))
                if self.seal == "broken":
                    skipped.append((f"path[{i}]", "seal"))
                elif h is None or self.key is None:
                    skipped.append((f"path[{i}]", "no-hash"))
                elif keyed_hash(self.key, unquote(a)) != h:
                    pdiff.append(f"path[{i}]")
                continue
            if a != r and PLACEHOLDER_RE.fullmatch(r) and self.seal == "broken":
                skipped.append((f"path[{i}]", "seal"))
                continue
            if a != r and PLACEHOLDER_RE.fullmatch(r):
                h = ((e.get("_tfValues") or {}).get("path") or {}).get(str(i))
                if PLACEHOLDER_RE.fullmatch(a):  # another placeholder is another value (QA r7 item 1)
                    pdiff.append(f"path[{i}]")
                    continue
                if h is None or self.key is None:
                    if h is None:
                        skipped.append((f"path[{i}]", "no-hash"))
                    continue
                if keyed_hash(self.key, unquote(a)) != h:  # recorded as the decoded segment
                    pdiff.append(f"path[{i}]")
        # body
        vdiff, missing, extra = list(pdiff), [], []
        vol_b = (e.get("_tfVolatile") or {}).get("body") or []

        def _off(p):  # `tag[]`, `tags[]` and `tag[1]` are covered by `--ignore-field tag` too (Review)
            return ignored(p, self.ignore) or ignored(re.sub(r"\[\d*\]", "", p), self.ignore)
        rec_b: dict | None = None
        r_fv: dict = {}
        shifted: set = set()
        post = e["request"].get("postData") or {}
        write = (e["request"].get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS")
        if agent_b is None and write and (post.get("text") or post.get("params")):
            skipped.append(("body", "not-read"))  # Chrome had a body but couldn't give it: listed, never silent
        elif agent_b is not None and post.get("_encoding") == "base64":
            skipped.append(("body", "binary"))  # a binary body isn't compared as text (README M4)
        elif agent_b is not None:
            if agent_dup and not (has_duplicate_keys(post.get("text")) or e.get("_tfDupKeys") is True):
                vdiff.append("body")  # a key the recording sent once, sent twice (QA r16_12): not the recorded write
            rec_b = recorded_body(e)
            rec_text = post.get("text") if post.get("text") is not None or not post.get("params") else None
            rec_unparsed = bool(rec_text) and rec_b is None
            agent_unparsed = bool(raw_body) and body_values(raw_body, "") is None and not agent_files
            if rec_unparsed or (rec_b == {} and agent_unparsed):
                # a body that isn't form, JSON or multipart (XML, plain text) on either side: compared whole, or,
                # when the tape's copy holds hidden values, listed as not compared. Never a silent pass (#55, review)
                if self.seal == "broken":
                    skipped.append(("body", "seal"))
                elif rec_unparsed and PLACEHOLDER_RE.search(rec_text):
                    skipped.append(("body", "not-parsed"))
                elif _norm_body(raw_body) != _norm_body(rec_text):
                    vdiff.append("body")
            elif rec_b is None:  # a body Chrome didn't give the recorder (NetLog, unread): listed, not compared
                skipped += [(p, "no-recorded-body") for p in agent_b] or ([("body", "no-recorded-body")]
                                                                          if raw_body else [])
            else:
                a_names = {field_name(p) for p in agent_b} | {field_name(p) for p in agent_files}
                post = e["request"].get("postData") or {}
                r_files = body_files(post.get("text"), post.get("mimeType", ""))
                r_names = {field_name(p) for p in rec_b} | {field_name(p) for p in r_files}
                missing, extra = sorted(r_names - a_names), sorted(a_names - r_names)
                # file parts: compared by contents; a field sent as a file of the same name, or the reverse, differs
                r_fv = body_file_values(post.get("text"), post.get("mimeType", ""))
                a_fv = agent_file_vals or {}
                for p in sorted(set(r_fv) & set(a_fv)):
                    if r_fv[p] != a_fv[p] and p not in vdiff:
                        vdiff.append(p)
                swapped = (set(a_fv) & {field_name(x) for x in rec_b}) | (set(r_fv) & {field_name(x) for x in agent_b})
                for p in sorted(swapped):
                    if p not in vdiff:
                        vdiff.append(p)
                # a form field's path from different names: a repeat vs a literal `tag%5B1%5D` (r11 review 3a)
                r_org = body_layout(post.get("text"), post.get("mimeType", ""))[0]
                a_org = agent_origins or {}
                # an omitted empty element of a repeat or array (`tag=&tag=x` sent as `tag=x`, a dropped null in a list)
                # shifts the rest: the agent's values are lined up with the recorded non-empty ones, in order, and each
                # compared through that recorded path's hash (Review, #55 refined ruling)
                pruned = None
                if raw_body is not None and _json_text(post.get("text")) and _json_text(raw_body) and (
                        any(_empty(v) for v in rec_b.values()) or any(_empty(v) for v in agent_b.values())):
                    try:
                        pruned = (_pruned_paths(post.get("text")), _pruned_paths(raw_body, drop_only_where=rec_b))
                    except (RecursionError, KeyError):  # very deep, or keys that share a path: compared as usual
                        pruned = None
                pairs, shifted = ([], set(rec_b) | set(agent_b)) if pruned else \
                    _empty_shift(rec_b, agent_b, r_org, a_org)
                if pruned:  # JSON with empty values on either side: compared with every empty value removed
                    rp, apn = pruned
                    for p in sorted(set(apn) & set(rp)):
                        pairs.append((apn[p][0], rp[p][0]))
                    for p in sorted(set(rp) - set(apn)):  # a recorded value the agent didn't send
                        o = rp[p][0]
                        if write and not _off(o) and o not in vol_b and not generated_by_name(o, kind="body"):
                            vdiff.append(o)
                    rec_paths = set(rec_b)
                    lengths = _array_lengths({q: v for q, (_o, v) in rp.items()})  # pruned: both sides line up
                    for p in sorted(set(apn) - set(rp)):  # a value where the recording had none or an empty one
                        o = apn[p][0]
                        if _off(o) or _off(p) or o in vdiff:
                            continue
                        # its name is in the recording, it's an extra array member (#56), or it sits in (or replaces) a
                        # container the recording sent empty
                        if field_name(p) in r_names or _past_end(p, lengths) \
                                or any(o.startswith(q + c) for q in rec_paths for c in ".[") \
                                or any(q.startswith(o + c) for q in rec_paths for c in ".["):
                            vdiff.append(o)
                    for p in sorted(set(agent_b) & set(rec_b)):  # both sent it empty, differently: `null` vs `""` (AC 14)
                        if _empty(agent_b[p]) and _empty(rec_b[p]) and \
                                self._compare(e, "body", p, agent_b[p], rec_b[p]) == "diff" and p not in vdiff:
                            vdiff.append(p)
                for p in sorted(set(agent_b) & set(rec_b) - shifted):
                    if p in r_org and p in a_org and r_org[p] != a_org[p] and p not in vdiff:
                        vdiff.append(p)
                    pairs.append((p, p))
                for ap, rp in pairs:
                    if ap is None:
                        vdiff.append(rp)
                        continue
                    r = self._compare(e, "body", rp, agent_b[ap], rec_b[rp])
                    if r == "diff":
                        vdiff.append(rp)
                    elif isinstance(r, tuple) and r[1]:
                        skipped.append((rp, r[1]))
                # an array of a different length: same field names, different values; a missing element the
                # recording sent empty isn't one (Review)
                rec_lengths = _array_lengths(rec_b)
                for p in sorted((set(agent_b) ^ set(rec_b)) - shifted):
                    if p in rec_b and p not in agent_b and _empty(rec_b[p]):
                        continue
                    if p in agent_b and p not in rec_b and _past_end(p, rec_lengths) and p not in vdiff:
                        vdiff.append(p)  # a member the recording's array didn't have, whatever its keys (#56)
                        continue
                    if field_name(p) in a_names & r_names and field_name(p) != p and p not in vdiff:
                        if self.seal == "broken":  # A7.4a: no value of the tape's is compared or listed (N11)
                            skipped.append((p, "seal"))
                        else:
                            vdiff.append(p)
        # an omitted recorded field counts as a values difference on a write unless the run wouldn't compare it anyway:
        # ignored (--ignore-field), generated by name, or marked generated at record time (Review)
        # nor when the recording sent it empty (`null`, `""`, `[]`, `{}`): clients drop empty fields (Go `omitempty`,
        # Jackson NON_NULL, JS `undefined`), so leaving one out isn't a different write (#55, refined ruling)
        rec_by_name: dict[str, list] = {}
        for rp, rv in (rec_b if isinstance(rec_b, dict) else {}).items():
            rec_by_name.setdefault(field_name(rp), []).append(rv)
        missing_values = [p for p in missing if write and not _off(p) and p not in vol_b
                          and not generated_by_name(p, kind="body")
                          and not (p in rec_by_name and all(_empty(v) for v in rec_by_name[p]))
                          and not (p in r_fv and not r_fv[p].replace("\x00", ""))  # an untouched file input
                          and p not in {field_name(x) for x in shifted}]  # an empty repeat left out, lined up
        return _Eval(e, not qdiff, qeq, qdiff, vdiff, missing, extra, skipped, missing_values)

    # ---- matching -------------------------------------------------------------------------------------------
    @staticmethod
    def _key(method: str, url: str) -> tuple:
        p = urlsplit(url)
        return ((method or "GET").upper(), f"{p.scheme}://{p.netloc}".lower(), norm_path(p.path or "/"))

    def _candidates(self, method: str, url: str) -> list[dict]:
        k = self._key(method, url)
        out = list(self.index.get(k, []))
        segs = _path_segments(url)
        for e in self.wild.get((k[0], k[1], len(segs)), []):
            rs = _path_segments(e["request"]["url"])
            if all(_segment_matches(a, r) for a, r in zip(segs, rs)) and e not in out:
                out.append(e)
        if not out:  # a hidden value holding `/` spans several of the agent's segments (r14_48)
            out = [e for e in self.wild_any.get((k[0], k[1]), []) if self._absorbed(e, segs) is not None]
        return out

    def _absorbed(self, e: dict, segs: list[str]) -> list[str] | None:
        """The agent's segments lined up with `e`'s, where a hidden segment takes several of them: only when every
        such joined value matches that segment's keyed hash, so an unrecorded deeper route (`/files/a/b/c/view`)
        stays off-script and, of two hidden segments, the split whose hashes match is the one (Review D, E). With no
        key, no hash or a broken seal nothing is absorbed."""
        if self.key is None or self.seal == "broken":
            return None
        hashes = (e.get("_tfValues") or {}).get("path") or {}
        rs = _path_segments(e["request"]["url"])
        for al in _absorb(segs, rs):
            joined = [i for i, (a, r) in enumerate(zip(al, rs)) if "/" in a and PLACEHOLDER_RE.fullmatch(r)]
            if joined and all(hashes.get(str(i)) == keyed_hash(self.key, unquote(al[i])) for i in joined):
                return al
        return None

    def default_origin(self) -> str | None:
        start = self.meta.get("start_url")
        if start:
            return origin_of(start)
        # the earliest document by recorded time, not the array's order, which the seal leaves free (N9 ruling)
        def when(x):  # an entry with no recorded time comes last, never first
            t = started_epoch(x)
            return (t is None, t or 0, x.get("_index") or 0)
        for e in sorted(self.entries, key=when):
            if e.get("_resourceType") == "Document" or "html" in (e["response"].get("content", {}).get("mimeType") or ""):
                return origin_of(e["request"]["url"])
        return self.origins[0] if self.origins else None

    def match(self, method: str, url: str, body: str | None = None, mime: str = "",
              resource_type: str | None = None, via: str = "browser") -> Response | None:
        url = url.split("#", 1)[0]
        method = (method or "GET").upper()
        agent_q = query_values(url)
        agent_b = body_values(body, mime) if body is not None else None
        if agent_b is None and body:
            agent_b = {}
        agent_files = body_files(body, mime) if body else []
        agent_file_vals = body_file_values(body, mime) if body else {}
        agent_dup = has_duplicate_keys(body)
        # per call, passed down, never kept on the tape: the HTTP replay answers requests on threads (Review race)
        agent_origins = body_layout(body, mime)[0] if body else {}
        raw_body = body if isinstance(body, str) else None
        with self._lock:
            call = Call(len(self.calls) + 1, time.time(), method, self.safe_url(url), resource_type, None, 404,
                        sorted(set(agent_b or {}) | set(agent_files)), via)
            self.raw_urls[call.seq] = url
            best: _Eval | None = None
            cands = self._candidates(method, url)
            if not cands:
                k = self._key(method, url)
                call.reason = "method" if k[1:] in self.paths else "unknown-path"
            else:
                self._agent_ctx = (url, repeated_query_names(url), _path_segments(url))  # once per request
                evals = [self._evaluate(e, url, agent_q, agent_b, agent_files, raw_body, agent_origins, agent_file_vals,
                                        agent_dup) for e in cands]
                ok = [ev for ev in evals if ev.query_ok]
                if not ok:
                    closest = sorted(evals, key=lambda ev: (-ev.query_equal, ev.e["_index"]))[0]
                    if self.loose_query:
                        best, call.query_diffs = closest, closest.query_diffs
                    else:
                        call.reason, call.closest = "query", self.safe_url(closest.e["request"]["url"])
                else:
                    def rank(ev):  # same field names first, then same values
                        return (len(ev.fields_missing) + len(ev.fields_extra), len(ev.value_diffs),
                                ev.e["response"]["status"] == 304)
                    top = min(rank(ev) for ev in ok)
                    group = [ev for ev in ok if rank(ev) == top]
                    fresh = sorted((ev for ev in group if not self.served.get(ev.e["_index"])),
                                   key=lambda ev: ev.e["_index"] in self.typed_past)
                    best = fresh[0] if fresh else group[-1]
                # --strict applies to a --loose-query answer too (QA r5 item 10)
                if best is not None and self.strict and (best.value_diffs or best.missing_values):
                    call.reason, call.closest, best = "values", self.safe_url(best.e["request"]["url"]), None
                    call.query_diffs = []  # refused, not served: no query difference to report (QA r6 item 15)
            background = resource_type in ("Ping", "ping") or bool(self.bg and self.bg.search(url)) or \
                bool(best and is_background(best.e, self.bg))
            call.background = background
            resp = None
            if best is not None:
                self.served[best.e["_index"]] = self.served.get(best.e["_index"], 0) + 1
                call.entry = best.e["_index"]
                call.value_diffs, call.fields_missing, call.fields_extra = best.value_diffs, best.fields_missing, \
                    best.fields_extra
                call.skipped = [list(s) for s in best.skipped]
                call.missing_values = list(best.missing_values)
                resp = self._response(best.e)
                call.status = resp.status
                call.reason = None
            elif background:
                resp = Response(204, "No Content", [], b"", -2)
                call.status = 204
            self.calls.append(call)
            return resp

    def _response(self, e: dict) -> Response:
        r = e["response"]
        headers = []
        for h in r.get("headers", []):
            n = h["name"]
            if n.startswith(":") or n.lower() in DROP_RESPONSE_HEADERS:
                continue
            headers.append((n, h["value"]))
        content = r.get("content", {})
        if "_file" in content:  # Playwright's recordHar with content: "attach"
            p = inside(self.base_dir, content["_file"])
            try:
                with open(p, "rb") as f:  # only a file in the tape's own folder
                    body = f.read()
            except (OSError, TypeError):
                body = b""
        else:
            body = body_bytes(content)
        if content.get("mimeType") and not any(n.lower() == "content-type" for n, _ in headers):
            headers.append(("Content-Type", content["mimeType"]))
        latency = 0.0
        if self.latency == "recorded":
            t = e.get("timings") if isinstance(e.get("timings"), dict) else {}
            ms = _ms(t.get("wait")) + _ms(t.get("receive"))
            latency = min(MAX_LATENCY, ms / 1000.0)
        return Response(r["status"], r.get("statusText") or "", headers, body, e["_index"], latency)


def _ms(v) -> float:
    """A HAR timing in ms. Other tools write -1, null or strings: those count as 0 (QA r2 item 14)."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return 0.0
    return f if f > 0 and f == f and f != float("inf") else 0.0


def not_in_replay(method: str, url: str) -> Response:
    msg = f"trumanflow: not in replay: {method} {url}\n".encode()
    return Response(404, "Not In Replay", [("Content-Type", "text/plain; charset=utf-8"),
                                           ("X-Trumanflow", "not-in-replay")], msg, -1)


def preflight_ok(headers: dict) -> Response:
    h = {k.lower(): v for k, v in headers.items()}
    out = [("Access-Control-Allow-Origin", h.get("origin", "*")),
           ("Access-Control-Allow-Methods", h.get("access-control-request-method", "GET, POST, PUT, PATCH, DELETE")),
           ("Access-Control-Allow-Headers", h.get("access-control-request-headers", "*")),
           ("Access-Control-Allow-Credentials", "true"), ("Access-Control-Max-Age", "600")]
    return Response(204, "No Content", out, b"", -1)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def parse_qs_pairs(url: str):
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)
