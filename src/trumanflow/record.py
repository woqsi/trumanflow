"""`trumanflow record`: Chrome + CDP logger + NetLog, then HAR, completeness check, redaction and scan."""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import json
import os
import re
import shutil
from typing import Awaitable, Callable

from . import __version__, chrome
from .completeness import compare
from .har import build_har, fill_bodies
from .logger import run_logger
from .redact import Redactor
from .scan import counts as scan_counts
from .scan import scan_har
from .values import (
    KEY_ALG,
    V2_SEALED,
    annotate,
    default_key_path,
    has_tape_metadata,
    new_key,
    new_tape_id,
    parse_key,
    read_key_file,
    seal,
    seal_ok,
    write_key,
)

SCHEMA_VERSION = 1


ENV_KEY_NOTE = "the TRUMANFLOW_KEY environment variable"


def _env_key() -> bytes | None:
    try:
        return parse_key(os.environ["TRUMANFLOW_KEY"]) if os.environ.get("TRUMANFLOW_KEY") else None
    except ValueError:
        return None


def make_key(tape_id: str, key_file: str | None = None) -> tuple[bytes, str]:
    """The tape's key, in the order every command reads one (N14 ruling): --key-file (a new key written there, mode
    600), else TRUMANFLOW_KEY when it's set (so `run` in the same environment finds the key that sealed the tape),
    else a new key at the default path. Returns (key, where)."""
    if key_file and os.path.exists(key_file):  # an existing --key-file is the key to use, never overwritten
        return read_key_file(key_file), key_file
    if not key_file and os.environ.get("TRUMANFLOW_KEY"):
        try:
            return parse_key(os.environ["TRUMANFLOW_KEY"]), ENV_KEY_NOTE
        except ValueError:
            raise ValueError("TRUMANFLOW_KEY is set but isn't a key (64 hex characters): fix it or unset it") from None
    key = new_key()
    path = key_file or default_key_path(tape_id)
    write_key(path, key)
    return key, path


_REPORT_URL_KEYS = ("url", "initiator", "referrer", "documentURL")


def _report_urls(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in _REPORT_URL_KEYS and isinstance(v, str):
                yield v
            else:
                yield from _report_urls(v)
    elif isinstance(o, list):
        for v in o:
            yield from _report_urls(v)


def _scrub_report_urls(o, r, learned: bool = False):
    """The completeness report's URLs (requests NetLog saw that may not be on the tape) are redacted by the rules a
    URL on the tape gets: their own secrets are found first (`?token=`, `/reset/<code>`, `#access_token=`), then
    every URL is scrubbed (r11 review 4e)."""
    if not learned:
        for u in _report_urls(o):
            try:
                r._collect_url_deep(u)
            except Exception:  # noqa: BLE001  (a report URL that won't parse is scrubbed as text below)
                pass
        r._compile()
    if isinstance(o, dict):
        for k, v in o.items():
            if k in _REPORT_URL_KEYS and isinstance(v, str):
                o[k] = r._scrub_url(v)
            else:
                _scrub_report_urls(v, r, True)
    elif isinstance(o, list):
        for v in o:
            _scrub_report_urls(v, r, True)


def redact_into(har: dict, meta: dict, *, redact: bool, keep_fields=(), redact_fields=(), hash_secrets=False,
                key_file: str | None = None, fresh: bool = False) -> dict:
    """Redact (or just annotate) a HAR and fill the sidecar's value fields. Returns har. fresh=True only for the HAR
    `record` has just built: its marks are trumanflow's own. Any other HAR that carries marks (a --no-redact tape, a
    tape redacted before, a HAR from elsewhere) keeps them only with a seal that verifies."""
    log = har["log"]
    old_key = None
    if redact and (log.get("_trumanflowRedacted") or (not fresh and has_tape_metadata(har))):
        # Redacting a tape again (QA r2 item 2, A7.1: resealing). Its hidden values are placeholders by now and
        # can't be hashed or chained again. With the tape's own key (--key-file if it exists, TRUMANFLOW_KEY, the
        # default path) and a seal that verifies, the marks are kept and resealed. Otherwise every mark that can't
        # be worked out again from the redacted data is dropped, never kept: chain marks and value hashes. The
        # generated-value marks are worked out again from what the tape shows.
        old_id = log.get("_tfTapeId")
        candidates = []
        if key_file and os.path.exists(key_file):
            with open(key_file, encoding="utf-8") as f:
                candidates.append(f.read())
        if os.environ.get("TRUMANFLOW_KEY"):
            candidates.append(os.environ["TRUMANFLOW_KEY"])
        if isinstance(old_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", old_id) \
                and os.path.exists(default_key_path(old_id)):
            with open(default_key_path(old_id), encoding="utf-8") as f:
                candidates.append(f.read())
        for c in candidates:
            try:
                k = parse_key(c)
            except ValueError:
                continue
            if seal_ok(k, har, meta, older=True):  # A7.5: an older (version-2) seal is accepted once, to reseal
                old_key = k
                break
        if old_key is not None and old_id:
            meta["tape_id"] = old_id
            if hash_secrets is None:  # not given: what the verified seal says, never the unsealed sidecar (r11 review)
                hash_secrets = bool(log.get("_tfHashSecrets"))
            if (log.get("_tfSeal") or {}).get("v") == 2:  # version 2 didn't cover every mark: keep only those it did
                for e in log["entries"]:
                    for f in [f for f in e if isinstance(f, str) and f.startswith("_tf") and f not in V2_SEALED]:
                        e.pop(f, None)
        else:
            dropped = 0
            for e in log["entries"]:  # every mark trumanflow wrote, how a request was found included (Review S2)
                for f in [f for f in e if isinstance(f, str) and f.startswith("_tf")]:
                    if f != "_tfStart":
                        dropped += 1
                    e.pop(f, None)
            if dropped:
                meta["_marks_dropped"] = dropped
    hash_secrets = bool(hash_secrets)
    meta.update({"schema_version": SCHEMA_VERSION, "tape_id": meta.get("tape_id") or new_tape_id(),
                 "keep_fields": sorted(keep_fields), "redact_fields": sorted(redact_fields),
                 "hash_secrets": bool(hash_secrets)})
    if redact:
        # The key, in the order every command reads one (N14, QA r11_04): --key-file, then TRUMANFLOW_KEY, then the
        # tape's own key (when its seal verified) or a new one. A verified old key's marks are kept; its value hashes
        # are bound to that key, so if the key changes they're dropped (values hidden then can't be compared).
        # A tape whose seal verified keeps its own key: its value hashes are bound to it, and `run` finds it among
        # the user's keys by the seal (QA r11_04). A new tape takes --key-file, then TRUMANFLOW_KEY, then a new key.
        given = read_key_file(key_file) if key_file and os.path.exists(key_file) else None
        if old_key is not None and given is not None and given != old_key:
            # an existing --key-file holding another key: it's the key asked for (never overwritten); the old value
            # hashes are bound to the old key, so they go, and redact says so
            key, where = given, key_file
            meta["_rekeyed"] = sum(1 for e in log["entries"] if e.pop("_tfValues", None) is not None)
        elif old_key is not None:
            key = old_key
            if key_file:
                if given is None:
                    write_key(key_file, key)
                where = key_file
            elif _env_key() == key:
                where = ENV_KEY_NOTE
            else:
                where = default_key_path(meta["tape_id"])
                if not os.path.exists(where):
                    write_key(where, key)
        else:
            key, where = make_key(meta["tape_id"], key_file)
        log["_tfTapeId"] = meta["tape_id"]
        log["_tfHashSecrets"] = bool(hash_secrets)
        r = Redactor(keep_fields, key=key, hash_secrets=hash_secrets, redact_fields=redact_fields)
        start = meta.get("start_url")
        # a verified seal's generated-value marks are trusted: annotating placeholders again can't find them, so they
        # are kept, not overwritten (QA r11_25)
        trusted_vol = [(e, copy.deepcopy(e.get("_tfVolatile"))) for e in log["entries"]] if old_key is not None else []
        r.redact_har(har, extra_urls=[start] if start else [])
        for e, vol in trusted_vol:
            if isinstance(vol, dict):
                cur = e.setdefault("_tfVolatile", {})
                for kind, paths in vol.items():
                    if isinstance(paths, list):
                        cur[kind] = sorted(set(cur.get(kind) or []) | set(paths))
        counts = r.summary()
        # the completeness report's URLs too: trumanflow.json is committed with the tape, and `check` and `record`
        # print them (r11 review, class 4)
        _scrub_report_urls(meta.get("completeness"), r)
        if start:  # the sidecar is committed with the tape: its start URL is redacted like the tape (QA r5 item 3)
            meta["start_url"] = r.extra_scrubbed[0]
        n = sum(len(v) for e in har["log"]["entries"] for v in (e.get("_tfValues") or {}).values())
        meta["redacted"] = counts
        meta["values_hashed"] = {"alg": KEY_ALG, "fields": n}
        meta["_key_path"] = where
        seal(key, har, meta)  # A7.1: last, over everything above
    else:
        # A7.5 (bug 4): a --no-redact tape is sealed too, so what trumanflow writes always carries a seal
        annotate(har)
        key, where = make_key(meta["tape_id"], key_file)
        log["_tfTapeId"] = meta["tape_id"]
        log["_tfHashSecrets"] = bool(hash_secrets)  # what the option said, sealed (N7)
        meta["redacted"] = None
        meta["values_hashed"] = {"alg": None, "fields": 0}
        meta["_key_path"] = where
        seal(key, har, meta)
    return har


def _private_dir(path: str):
    os.makedirs(path, exist_ok=True)
    os.chmod(path, 0o700)


def write_private_json(path: str, obj, indent=None):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=indent)


async def record(
    out_dir: str,
    *,
    start_url: str | None = None,
    attach_port: int | None = None,
    chrome_path: str | None = None,
    headless: bool = False,
    netlog: bool = True,
    redact: bool = True,
    keep_raw: bool = False,
    keep_fields: tuple = (),
    redact_fields: tuple = (),
    hash_secrets: bool = False,
    key_file: str | None = None,
    until: Callable[[int], Awaitable[None]] | None = None,
    log: Callable[[str], None] = print,
) -> dict:
    """Record until `until(port)` returns (default: until the browser closes). Returns the sidecar dict."""
    out_dir = os.path.abspath(out_dir)
    if os.path.exists(os.path.join(out_dir, "tape.har")):
        raise FileExistsError(f"{out_dir} already holds a tape; pick another name or delete it")
    _private_dir(out_dir)
    raw = os.path.join(out_dir, ".raw")
    _private_dir(raw)

    proc = None
    if attach_port:
        port, netlog = attach_port, False
    else:
        port = chrome.free_port()
        proc = chrome.launch(os.path.join(raw, "profile"), port, chrome=chrome_path, headless=headless,
                             netlog=os.path.join(raw, "netlog.json") if netlog else None,
                             stderr_path=os.path.join(raw, "chrome.stderr.log"), online=True)

    stop, ready = asyncio.Event(), asyncio.Event()
    logger_task = asyncio.create_task(run_logger(port, raw, stop, ready))
    try:
        await asyncio.wait_for(ready.wait(), 20)
    except asyncio.TimeoutError:
        stop.set()
        await logger_task
        if proc:
            await chrome.close(port, proc)
        raise RuntimeError("the recorder could not attach to Chrome") from None

    if start_url:
        await chrome.navigate_first_tab(port, start_url)
    log(f"READY: recording every network call. Chrome debugging port {port}.")

    async def browser_gone():
        while True:
            if proc is not None and proc.poll() is not None:
                return
            if proc is None and not chrome.is_up(port):
                return
            await asyncio.sleep(0.5)

    try:
        if until is not None:
            await until(port)
        else:
            await browser_gone()
    finally:
        await asyncio.sleep(1)  # let the last body fetches land
        stop.set()
        lines = await logger_task
        if proc:
            await chrome.close(port, proc)

    jsonl = os.path.join(raw, "network.jsonl")
    har = build_har(jsonl)
    meta: dict = {
        "trumanflow": __version__,
        "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "start_url": start_url,
        "logger_lines": lines,
        "entries": len(har["log"]["entries"]),
    }
    netlog_path = os.path.join(raw, "netlog.json")
    if netlog and os.path.exists(netlog_path):
        report, recovered, added = compare(netlog_path, jsonl)
        if added:  # requests only NetLog saw, such as unload beacons, go on the tape too
            entries = har["log"]["entries"] + added
            entries.sort(key=lambda e: e["startedDateTime"])
            for i, e in enumerate(entries):
                e["_index"] = i
            har["log"]["entries"] = entries
        meta["bodies_recovered_from_netlog"] = fill_bodies(har, recovered)
        meta["completeness"] = report
    else:
        meta["completeness"] = None

    downloads = os.path.join(raw, "downloads")
    meta["downloads_not_kept"] = len(os.listdir(downloads)) if os.path.isdir(downloads) else 0

    har = redact_into(har, meta, redact=redact, keep_fields=keep_fields, redact_fields=redact_fields,
                      hash_secrets=hash_secrets, key_file=key_file, fresh=True)
    key_path = meta.pop("_key_path", None)
    findings = scan_har(har, keep_fields=keep_fields)
    meta["scan"] = scan_counts(findings)
    findings = [f for f in findings if f["severity"] != "low"]

    write_private_json(os.path.join(out_dir, "tape.har"), har)
    write_private_json(os.path.join(out_dir, "trumanflow.json"), meta, indent=1)
    if keep_raw:
        log(f"raw files kept in {raw} (they hold every secret in the session; delete them when done)")
    else:
        shutil.rmtree(raw, ignore_errors=True)
    meta["_findings"] = findings
    meta["_key_path"] = key_path
    return meta
