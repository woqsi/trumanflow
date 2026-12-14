"""trumanflow command line."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import traceback

from . import __version__, chrome
from .completeness import format_report
from .diff import KINDS, diff, format_diff
from .har import load_har
from .record import record, redact_into, write_private_json
from .replay_browser import BrowserReplay, DeadProxy, offline_flags, write_replay_prefs
from .replay_http import HTTPReplay
from .scan import counts as scan_counts
from .scan import format_findings, scan_har
from .tape import Tape, har_for, load_sidecar, sidecar_for
from .values import SEAL_NOTE, default_key_path, field_arg, parse_key

ATTACH_WARNING = ("WARNING: --attach replays inside a Chrome that trumanflow did not start, so DNS stays on there: "
                  "start it with --host-resolver-rules=\"MAP * ~NOTFOUND\" to turn DNS off. WebRTC and page "
                  "prefetching are only off in a Chrome trumanflow starts (they're closed by profile preferences), so "
                  "here WebSockets, WebRTC and speculation-rules prefetch can reach the real site. Once the replay "
                  "stops, that Chrome is back on the real network.")
ATTACH_HELP = ("Start that Chrome with --remote-debugging-port=PORT and --user-data-dir=<a folder of its own>: "
               "since Chrome 136 the port is ignored on your default profile.")

WARNING = ("Recordings can hold secrets and personal data. Redaction is best effort; "
           "record with test accounts, run `trumanflow scan`, and never commit a tape of a real account.")


class UsageError(Exception):
    """A usage or input problem: exit 2 with a one-line message."""


def err(msg: str):
    print(msg, file=sys.stderr)


def _regex(value: str | None, flag: str):
    if not value:
        return None
    try:
        return re.compile(value)
    except re.error as e:
        raise UsageError(f"{flag}: not a valid regular expression ({e})") from None


def _fail_on(value: str | None) -> tuple:
    if not value:
        return ("none",)
    kinds = tuple(k.strip() for k in value.split(",") if k.strip())
    bad = [k for k in kinds if k not in KINDS + ("any", "none")]
    if bad:
        raise UsageError(f"--fail-on: unknown kind {', '.join(bad)} (use {', '.join(KINDS)}, any or none)")
    return kinds


def _interrupt_event() -> asyncio.Event:
    """Set on Ctrl+C or SIGTERM, so commands stop cleanly and still print their report."""
    ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for s in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(s, ev.set)
        except (NotImplementedError, RuntimeError):
            # Windows has no loop signal handlers: a plain handler that wakes the loop does the same job.
            try:
                signal.signal(s, lambda *_: loop.call_soon_threadsafe(ev.set))
            except (ValueError, OSError):  # not the main thread, or a signal this platform lacks
                pass
    return ev


def _tape_dir(name: str, base: str) -> str:
    seps = [os.sep] + ([os.altsep] if os.altsep else [])
    return name if any(s in name for s in seps) or name.startswith(".") else os.path.join(base, name)


def _check_attach(port: int):
    if not chrome.is_up(port):
        raise RuntimeError(f"no Chrome debugging port at 127.0.0.1:{port}. {ATTACH_HELP}")


# ---- record --------------------------------------------------------------------
def _check_env_key():
    """TRUMANFLOW_KEY, when set, is the key record and redact seal with (N14): a wrong one is an input error before
    any work starts, never after a recording session."""
    v = os.environ.get("TRUMANFLOW_KEY")
    if v:
        try:
            parse_key(v)
        except ValueError:
            raise UsageError("TRUMANFLOW_KEY is set but isn't a key (64 hex characters): fix it or unset it") from None


def _key_hint(key_path: str, out: str) -> str:
    from .record import ENV_KEY_NOTE
    if key_path == ENV_KEY_NOTE:
        return ("Values are compared through the key in TRUMANFLOW_KEY (the tape is sealed with it): keep that "
                "variable set where you run this tape, e.g. as a CI secret.")
    return (f"Values are compared through a key kept outside the tape: {key_path}. "
            f"For CI, `trumanflow key {out}` prints it for a TRUMANFLOW_KEY secret.")


async def cmd_record(a) -> int:
    if not a.key_file:  # --key-file wins: the variable isn't used then (r11_22)
        _check_env_key()
    elif os.path.exists(a.key_file):  # an existing --key-file is the key: check it before the session (r11 review)
        from .values import read_key_file
        try:
            read_key_file(a.key_file)
        except ValueError as ex:
            raise UsageError(str(ex)) from None
    out = _tape_dir(a.name, a.dir)
    if a.attach:
        _check_attach(a.attach)
    stop = _interrupt_event()

    async def until(port):
        async def gone():
            while chrome.is_up(port):
                await asyncio.sleep(0.5)
        waiters = [asyncio.create_task(stop.wait()), asyncio.create_task(gone())]
        await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
        for w in waiters:
            w.cancel()

    print(f"Recording into {out}")
    print("Click through the flow in the Chrome window. Press Ctrl+C here (or close Chrome) when you are done.")
    if not a.no_redact:
        print("Redaction is on: cookies, auth headers, tokens and secret-named fields are masked before the tape is "
              "written.")
    else:
        print("WARNING: --no-redact. The tape will hold every cookie, token and value you type. Never share it.")
    meta = await record(out, start_url=a.start_url, attach_port=a.attach, chrome_path=a.chrome, headless=a.headless,
                        netlog=not a.no_netlog, redact=not a.no_redact, keep_raw=a.keep_raw,
                        keep_fields=tuple(a.keep_field or ()), redact_fields=tuple(a.redact_field or ()),
                        hash_secrets=a.hash_secrets, key_file=a.key_file, until=until)
    findings = meta.pop("_findings")
    key_path = meta.pop("_key_path", None)
    print(f"\nWrote {os.path.join(out, 'tape.har')}: {meta['entries']} requests")
    if meta["completeness"]:
        print(format_report(meta["completeness"], show=10))
    else:
        print("Completeness check skipped (no NetLog: attached to an existing Chrome, or --no-netlog).")
    if meta["redacted"] is not None:
        print("Redacted: " + (", ".join(f"{k} {n}" for k, n in meta["redacted"].items()) or "nothing found"))
    if key_path:
        print(_key_hint(key_path, out))
    print(format_findings(findings, show=15))
    print(WARNING)
    return 0


# ---- replay helpers ------------------------------------------------------------
def _load_tape(a) -> Tape:
    _regex(getattr(a, "ignore", None), "--ignore")
    _regex(getattr(a, "background", None), "--background")
    tape = Tape.load(a.tape, key_file=getattr(a, "key_file", None), strict=getattr(a, "strict", False),
                     ignore_params=tuple(getattr(a, "ignore_param", None) or ()),
                     ignore_fields=tuple(getattr(a, "ignore_field", None) or ()),
                     loose_query=getattr(a, "loose_query", False), background=getattr(a, "background", None),
                     latency=getattr(a, "latency", "none") or "none", safe_url=safe_url)
    fail_on = getattr(a, "fail_on_kinds", ("none",))
    needs_values = getattr(a, "strict", False) or bool({"values", "secrets", "any"} & set(fail_on))
    if tape.seal == "broken":
        err(f"trumanflow: {SEAL_NOTE}")
    elif tape.seal == "unchecked":
        err("trumanflow: tape seal not checked (no key)")
    verdict = getattr(a, "strict", False) or any(k != "none" for k in fail_on)
    if verdict and tape.seal == "broken":  # A7.5: a tape that can't be trusted can't give a verdict (exit 2)
        flags = "--strict" if getattr(a, "strict", False) else f"--fail-on {','.join(fail_on)}"
        raise UsageError(f"{flags} needs a tape that can be trusted, and this one can't: {SEAL_NOTE} (or none of "
                         "the keys you hold (--key-file, TRUMANFLOW_KEY, the default key) is this tape's)")
    checked = tape.values_checked() if needs_values else True
    if checked is not True:
        flags = "--strict" if getattr(a, "strict", False) else f"--fail-on {','.join(fail_on)}"
        why = checked.get("false", "") if isinstance(checked, dict) else ""
        if tape.key is None:
            raise UsageError(f"{flags} needs this tape's key to compare values, and there is none: {why}. Pass "
                             f"--key-file PATH or set TRUMANFLOW_KEY (64 hex characters; `trumanflow key TAPE` prints "
                             f"it on the machine that recorded the tape).")
        raise UsageError(f"{flags} needs this tape's values compared, and they can't be: {why}")
    return tape


def _url_redactor(url: str):
    """A redactor that knows the secrets in this URL: the redaction's own rules on its path, query (GraphQL
    `variables` included) and fragment, and on a URL or path carried in a query value (`?next=/reset/<token>`)."""
    from .redact import Redactor
    r = Redactor()
    try:
        r._collect_url_deep(url)  # nested URLs as deep as the tape's own redaction follows them
    except Exception:  # noqa: BLE001  (masking must never fail)
        pass
    r._compile()
    return r


def safe_start_url(url: str) -> str:
    """A start URL for printing: redacted like a request URL on a tape (a token in the path or in a URL carried in the
    query, a secret or personal query value), so a CI log never holds it (QA r5 item 3, r6 item 10, r7 item 8). The
    agent still gets the real URL."""
    if not url:
        return url
    try:
        return _url_redactor(url)._scrub_url(url, request=True)
    except Exception:  # noqa: BLE001  (printing must never fail; fall back to the report's masking)
        return safe_url(url)


def safe_url(url: str) -> str:
    """A URL for the report: values of secret-named parameters, a token in the path, secrets in GraphQL variables or
    in a URL carried in the query, and anything shaped like a secret, masked."""
    from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

    from .redact import sensitive_name
    try:
        p = urlsplit(url)
    except ValueError:
        return url
    r = _url_redactor(url)
    if p.path:  # a token in the path (/reset/<token>), by the redaction's own rule (QA r6 item 10)
        segs = p.path.split("/")
        p = p._replace(path="/".join("tfredacted" if s and unquote(s) in r.secrets else s for s in segs))
        url = urlunsplit(p)
    if p.query:
        pairs = parse_qsl(p.query, keep_blank_values=True)
        # secret shapes are checked on the decoded value: ghp%5F... is ghp_... (QA r8 N3)
        q = [(k, "tfredacted" if v and (sensitive_name(k) or r.scrub(v) != v) else v) for k, v in pairs]
        if q != pairs:  # rewritten only when a value is masked: otherwise the agent's own encoding stays (%20, not +)
            url = urlunsplit(p._replace(query=urlencode(q, safe=":/@,")))
    return r.scrub(url)


async def _start_browser(tape: Tape, a, headless: bool):
    """Returns (port, proc, profile_dir, replay)."""
    proc = profile = dead = None
    if a.attach:
        _check_attach(a.attach)
        port = a.attach
        err(ATTACH_WARNING)
    else:
        port = a.port or chrome.free_port()
        profile = tempfile.mkdtemp(prefix="trumanflow-profile-")
        dead = None
        if a.passthrough:
            extra = ["--test-type"]
        else:
            dead = DeadProxy()
            extra = offline_flags(dead.port)
            write_replay_prefs(profile)
        try:
            proc = chrome.launch(profile, port, chrome=a.chrome, headless=headless, extra_args=extra,
                                 online=a.passthrough)
        except Exception:
            if dead:
                dead.close()
            raise
    replay = BrowserReplay(tape, port, passthrough=a.passthrough, log=None if a.quiet else (lambda m: print("  " + m)))
    replay.dead_proxy = dead
    await replay.start()
    await asyncio.sleep(0.3)  # let existing targets attach before the agent starts
    return port, proc, profile, replay


async def _check_browser_alive(port, proc, profile, replay):
    """QA r5 item 2: a replay Chrome that crashed during the run is a replay error (exit 3), even when no CDP command
    was pending when it died. A Chrome that exited cleanly (an agent's browser.close()) isn't. --attach: the
    Chrome is the agent's own, so its life is the agent's business."""
    if proc is None:
        return
    code = proc.poll()
    down = code is None and (replay.connection_lost() or not chrome.is_up(port))
    for _ in range(100):  # Chrome gone or going: wait for its exit code (a crash handler can hold it for seconds)
        if code is not None or not down:
            break
        await asyncio.sleep(0.1)
        code = proc.poll()
    if code == 0:
        # closed cleanly (the agent's Browser.close): a request it left pending couldn't be answered, and that's the
        # agent's doing, not the replay's (QA r8 lead 15)
        for e in getattr(replay, "errors", []):
            if e.get("severity") == "error" and re.search(r"Session with given id not found|no close frame|connection "
                                                           r"closed|Target closed|Invalid InterceptionId", e["error"]):
                e["severity"] = "warning"
                e["error"] += " (the browser was closed before it was answered)"
    if code not in (None, 0):
        replay.error(f"the replay Chrome died during the run (exit code {code}); the result can't be trusted")
    elif code is None and down:
        replay.error("the replay Chrome stopped answering during the run; the result can't be trusted")


async def _stop_browser(port, proc, profile, replay):
    # Close our Chrome while interception is still on: once the replay detaches, anything Chrome still sends
    # (a service-worker update check, a poll) would go to the network. An attached Chrome is the agent's own,
    # so it keeps running, and from then on it is a normal browser again.
    replay.stopping = True
    if proc:
        await chrome.close(port, proc)
    await replay.stop()
    if getattr(replay, "dead_proxy", None):
        replay.dead_proxy.close()
    if profile:
        shutil.rmtree(profile, ignore_errors=True)


def _finish(tape: Tape, a, replay: BrowserReplay | None = None, http: HTTPReplay | None = None,
            agent_rc: int | None = None) -> int:
    """Print the report and the final line, write --report, and return the exit code."""
    fail_on = getattr(a, "fail_on_kinds", ("none",))
    d = diff(tape, getattr(a, "ignore", None), fail_on)
    errors = (replay.errors if replay else []) + (http.errors if http else [])
    websockets = []
    for u in (replay.websockets if replay else []):
        w = {"url": safe_url(u)}
        if getattr(a, "attach", None) or getattr(a, "passthrough", False):
            w["live_connection_possible"] = True
        websockets.append(w)
    code = 0
    if any(e["severity"] == "error" for e in errors):
        code = 3
    elif d["failed_on"]:
        code = 1
    elif agent_rc not in (None, 0):
        code = 2
    d.update({"exit_code": code, "agent_exit_code": agent_rc, "replay_errors": errors, "websockets": websockets,
              "latency": getattr(a, "latency", "none") or "none"})
    print()
    print(format_diff(d))
    for w in websockets:
        print(f"WebSocket: the page opened {w['url'][:110]}; WebSockets aren't replayed")
    if errors:
        n_err = sum(1 for e in errors if e["severity"] == "error")
        print(f"REPLAY ERRORS: {n_err} error(s), {len(errors) - n_err} warning(s)")
        for e in errors[:10]:
            print(f"   {e['severity']}: {e['error'][:160]}" + (f"  [{e['url'][:80]}]" if e["url"] else ""))
    fd = d["first_divergence"]
    fail = ",".join(fail_on)
    report_failed = False
    if getattr(a, "report", None):
        try:
            write_private_json(a.report, d, indent=1)
            print(f"report: {a.report}")
        except OSError as e:
            # an input error (exit 2), but 3 > 1 > 2: a divergence or replay error keeps its code (QA r5 item 13)
            err(f"trumanflow: can't write the report to {a.report}: {e.strerror or e}")
            report_failed = True
            if code == 0:
                code = 2
                d["exit_code"] = code
    # built after the report is written, so its exit code is the run's (an unwritable --report is exit 2)
    if code == 3:
        line = "REPLAY ERROR: the replay itself failed, so this result can't be trusted (exit 3)"
    elif d["failed_on"]:
        # one form, as the README says: `secrets` is a kind like the others (#76); --strict is named when it's set
        how = f"--fail-on {fail}" + (", --strict" if getattr(a, "strict", False) else "")
        line = f"FAILED: diverged on {','.join(d['failed_on'])} ({how})"
    elif fd is None:
        line = "MATCHED: the agent's steps matched the recording"
        if code == 2:  # matched, but the run still failed: say why (Review)
            line += (f"; the agent exited with {agent_rc} (exit 2)" if agent_rc not in (None, 0)
                     else "; the report couldn't be written (exit 2)")
    else:
        where = f"agent step {fd['agent_step']}" if fd["agent_step"] else "the end of the run"
        why = "the agent failed" if code == 2 and agent_rc not in (None, 0) else \
            "the report couldn't be written" if report_failed and code == 2 else f"--fail-on is {fail}"
        line = f"DIVERGED at {where} (exit {code}: {why})"
    if d["folded"]:
        line += f"; {len(d['folded'])} reads folded as typing"
    if getattr(tape, "seal", None) == "broken":
        line += "; tape changed since it was sealed: typing, generated-value and value checks off"
    elif d["values_checked"] is not True:
        line += "; values not checked (no key)"
    n_body = len(d.get("bodies_not_compared") or [])
    if n_body:  # a write body nothing could compare is never a silent pass (QA r16_11)
        line += f"; {n_body} write bod{'ies' if n_body != 1 else 'y'} not compared (binary or unreadable)"
    n_sec = len(d.get("secrets_not_compared") or [])
    if n_sec:  # #55 Option B: an uncompared secret on a write is never a silent pass
        line += (f"; {n_sec} secret field{'s' if n_sec != 1 else ''} not compared "
                 "(record or redact with --hash-secrets to compare them)")
    print(line)
    if fd is not None and fail == "none" and code == 0 and not getattr(a, "strict", False):
        err("trumanflow: add --fail-on to fail CI on this")
    if n_sec and not {"secrets", "any"} & set(fail_on) and not getattr(a, "strict", False):
        err(f"trumanflow: {n_sec} secret field{' on a write step wasn' if n_sec == 1 else 's on write steps weren'}"
            "'t compared (report "
            "\"secrets_not_compared\"); record or redact with --hash-secrets to compare them, or add secrets to "
            "--fail-on to fail on them")
    if d["folded"] and not {"folded", "any"} & set(fail_on):  # #76: the choice is visible, under `none` too
        err(f"trumanflow: {len(d['folded'])} reads were folded as typing (report \"folded\"); "
            "add folded to --fail-on to fail on them")
    return code


# ---- browser / serve -----------------------------------------------------------
async def cmd_browser(a) -> int:
    tape = _load_tape(a)
    stop = _interrupt_event()
    port, proc, profile, replay = await _start_browser(tape, a, headless=a.headless)
    start = a.start_url or tape.meta.get("start_url")
    print(f"Replaying {len(tape.entries)} recorded requests. "
          + ("Requests not on the tape go to the network (--passthrough)." if a.passthrough else
             "Requests not on the tape get 404 not in replay."))
    print(f"CDP endpoint: http://127.0.0.1:{port}   (Playwright connect_over_cdp, browser-use, "
          f"chrome-devtools-mcp --browser-url)")
    if start and not a.attach:
        try:
            await chrome.navigate_first_tab(port, start)
            print(f"Opened {safe_start_url(start)}")
        except Exception as e:  # noqa: BLE001  (Chrome died while opening it: the report says so, exit 3)
            if chrome.is_up(port):
                raise
            err(f"trumanflow: the replay Chrome went away while opening the start URL ({type(e).__name__})")
    print("Ctrl+C to stop and see the report.")

    async def gone():
        while chrome.is_up(port):
            await asyncio.sleep(0.5)
    waiters = [asyncio.create_task(stop.wait()), asyncio.create_task(gone())]
    await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
    for w in waiters:
        w.cancel()
    await _check_browser_alive(port, proc, profile, replay)  # a crash is a replay error here too (QA r6 item 9)
    await _stop_browser(port, proc, profile, replay)
    return _finish(tape, a, replay)


async def cmd_serve(a) -> int:
    tape = _load_tape(a)
    stop = _interrupt_event()
    srv = HTTPReplay(tape, a.port, a.origin, rewrite=not a.no_rewrite, log=None if a.quiet else (lambda m: print("  " + m)))
    srv.start()
    print(f"Replaying {srv.origin} at {srv.base_url}")
    for o in tape.origins:
        if o != srv.origin:
            print(f"   {o} at {srv.local_url(o)}")
    print("Ctrl+C to stop and see the report.")
    await stop.wait()
    srv.stop()
    return _finish(tape, a, http=srv)


# ---- run -------------------------------------------------------------------------
async def cmd_run(a) -> int:
    cmd = a.command
    if not cmd:
        raise UsageError("usage: trumanflow run TAPE -- <agent command>")
    tape = _load_tape(a)
    env = dict(os.environ)
    browser = None
    srv = None
    if a.mode in ("browser", "both"):
        browser = await _start_browser(tape, a, headless=not a.headed)
        port = browser[0]
        env["TRUMANFLOW_CDP_URL"] = f"http://127.0.0.1:{port}"
        env["TRUMANFLOW_CDP_PORT"] = str(port)
        env["TRUMANFLOW_WS_ENDPOINT"] = chrome.browser_ws_url(port)
    if a.mode in ("http", "both"):
        srv = HTTPReplay(tape, 0, a.origin, log=None if a.quiet else (lambda m: print("  " + m)))
        srv.start()
        env["TRUMANFLOW_BASE_URL"] = srv.base_url
    start = a.start_url or tape.meta.get("start_url") or ""
    env["TRUMANFLOW_START_URL"] = start
    shown = dict(env, TRUMANFLOW_START_URL=safe_start_url(start))  # a CI log is not the place for a start URL's token
    print("trumanflow: replay is up; " + ", ".join(f"{k}={shown[k]}" for k in
                                                   ("TRUMANFLOW_CDP_URL", "TRUMANFLOW_BASE_URL", "TRUMANFLOW_START_URL")
                                                   if env.get(k)))
    print("trumanflow: running " + " ".join(cmd))
    try:
        agent = await asyncio.create_subprocess_exec(*cmd, env=env)
    except OSError as e:
        if browser:
            await _stop_browser(*browser)
        if srv:
            srv.stop()
        why = f"command not found: {cmd[0]}" if isinstance(e, FileNotFoundError) else (e.strerror or str(e))
        raise UsageError(f"can't start the agent: {why}") from None
    async def chrome_died():
        """QA r8 N5: a replay Chrome that dies while the agent waits ends the run now, not when the agent gives up.
        A Chrome the agent closed cleanly (exit 0) isn't a death: the agent may still be finishing."""
        proc = browser[1] if browser else None
        while proc is not None:
            code = proc.poll()
            if code not in (None, 0):
                return code
            await asyncio.sleep(0.5)
        await asyncio.Event().wait()  # no Chrome of ours to watch

    waiter = asyncio.ensure_future(agent.wait())
    watcher = asyncio.ensure_future(chrome_died())
    try:
        done, _ = await asyncio.wait({waiter, watcher}, timeout=a.timeout or None, return_when=asyncio.FIRST_COMPLETED)
        if waiter in done:
            rc = waiter.result()
        elif watcher in done:
            err(f"trumanflow: the replay Chrome died while the agent was running (exit code {watcher.result()}); "
                "stopping the agent")
            agent.kill()
            rc = await waiter
        else:
            agent.kill()
            await waiter
            rc = 124
            err(f"trumanflow: the agent timed out after {a.timeout}s")
    finally:
        watcher.cancel()
    await asyncio.sleep(0.5)
    if browser:
        await _check_browser_alive(*browser)
        await _stop_browser(*browser)
    if srv:
        srv.stop()
    if rc != 0:
        err(f"trumanflow: the agent exited with code {rc}")
    return _finish(tape, a, browser[3] if browser else None, srv, rc)


# ---- check / scan / redact / key -----------------------------------------------
def cmd_check(a) -> int:
    side = sidecar_for(a.tape)
    if not side:
        raise UsageError("no trumanflow.json next to this tape: completeness is only known for tapes recorded "
                         "with trumanflow")
    meta = load_sidecar(side)
    rep = meta.get("completeness")
    if not isinstance(rep, dict) or not rep:
        print("no completeness check for this tape (recorded without NetLog)")
        return 0
    print(format_report(rep, show=a.show))
    return 0 if rep["unexplained"] == 0 and not rep["bodies_lost"] else 1


def cmd_scan(a) -> int:
    path, keep = a.tape, ()
    keep = tuple(load_sidecar(sidecar_for(path)).get("keep_fields") or ())
    path = har_for(path)
    _regex(a.allow, "--allow")
    findings = scan_har(load_har(path), keep_fields=keep, allow=a.allow, min_severity=a.min_severity)
    if a.json:  # stdout is the JSON alone, so it parses; the summary goes to stderr (QA r13_56)
        err(format_findings(findings, show=a.show))
        print(json.dumps(findings, indent=1))
    else:
        print(format_findings(findings, show=a.show))
    return 1 if findings else 0


def cmd_redact(a) -> int:
    from .redact import inline_attachments
    # a tape folder or its tape.har: the same tape, its trumanflow.json read too (r11 review, class 1)
    har_path = har_for(a.har)
    old = load_sidecar(sidecar_for(a.har))
    har = load_har(har_path)
    # Playwright content: "attach": the side files sit beside the HAR itself, also when it's opened through a link
    inline_attachments(har, os.path.dirname(os.path.realpath(har_path)))
    os.makedirs(a.out, exist_ok=True)
    os.chmod(a.out, 0o700)
    meta = {"trumanflow": __version__, "source": os.path.basename(har_path)}
    for f in ("start_url", "completeness"):  # what the tape's sidecar says stays with it
        if old.get(f) is not None:
            meta[f] = old[f]
    # field rules come from the command line only: an unsealed sidecar can't keep a value readable (r11 review).
    # --hash-secrets not given: the verified seal's own setting is kept
    keep = tuple(a.keep_field or ())
    har = redact_into(har, meta, redact=True, keep_fields=keep, redact_fields=tuple(a.redact_field or ()),
                      hash_secrets=True if a.hash_secrets else None, key_file=a.key_file)
    not_carried = sorted(set(old.get("keep_fields") or []) - set(keep))
    key_path = meta.pop("_key_path", None)
    rekeyed, marks_dropped = meta.pop("_rekeyed", None), meta.pop("_marks_dropped", None)
    meta["entries"] = len(har["log"]["entries"])
    meta.setdefault("completeness", None)
    findings = scan_har(har, keep_fields=keep)
    meta["scan"] = scan_counts(findings)
    findings = [f for f in findings if f["severity"] != "low"]
    write_private_json(os.path.join(a.out, "tape.har"), har)
    write_private_json(os.path.join(a.out, "trumanflow.json"), meta, indent=1)
    print(f"Wrote {os.path.join(a.out, 'tape.har')}. Redacted: " +
          (", ".join(f"{k} {n}" for k, n in meta["redacted"].items()) or "nothing found"))
    if key_path:
        print(_key_hint(key_path, a.out))
    if not_carried:
        print("The tape was made with --keep-field " + ", ".join(not_carried) + ": pass it again to keep those "
              "fields readable (field rules aren't taken from trumanflow.json).")
    if rekeyed:
        print(f"Resealed with the key in --key-file, not the tape's own, so the value hashes on {rekeyed} request(s) "
              "were dropped: those hidden values can't be compared.")
    if marks_dropped:
        print(f"No key you hold verifies this tape's seal, so {marks_dropped} trumanflow mark(s) were dropped, not "
              "kept: typing, generated-value and value checks on them are off until the tape is recorded again.")
    print(format_findings(findings))
    return 0


def cmd_key(a) -> int:
    side = sidecar_for(a.tape)
    meta = load_sidecar(side)
    har = load_har(har_for(a.tape))
    # The tape's own key: --key-file or the default path. Never TRUMANFLOW_KEY, which may hold another tape's key
    # (QA r2 item 16). A tape.har copied away from its folder names its own tape id (QA r13_51).
    tape_id = meta.get("tape_id") or (har["log"].get("_tfTapeId") if isinstance(har["log"].get("_tfTapeId"), str)
                                      else None)
    if not side and not tape_id and not a.key_file:
        raise UsageError(f"no trumanflow.json with {a.tape}, and the HAR names no tape id")
    path = a.key_file or (default_key_path(tape_id) if tape_id else None)
    if not path or not os.path.exists(path):
        raise UsageError(f"no key for this tape at {path or '(the tape has no tape_id)'}: keys live on the machine "
                         "that recorded or redacted the tape")
    from .values import read_key_file, seal_ok
    key = read_key_file(path)
    sealed_side = meta.get("seal") is not None
    if not sealed_side and not har["log"].get("_tfSeal"):
        err("WARNING: this tape has no seal, so trumanflow can't check this is its key.")
    else:  # print it only if it's this tape's key: the seal says so (r11 review)
        if not seal_ok(key, har, meta, sidecar=sealed_side):
            raise UsageError(f"the key at {path} doesn't verify this tape's seal: it isn't this tape's key, or the "
                             "tape changed since it was sealed")
    err("WARNING: anyone with this key and the tape can test guesses against the tape's hashed values. Store it "
        "as a CI secret (TRUMANFLOW_KEY), never in the repository.")
    print(key.hex())
    return 0


# ---- parser ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="trumanflow", description="Freeze a website for your browser agent: record a "
                                "flow once, then answer every request from the recording, offline. " + WARNING)
    p.add_argument("--version", action="version", version=f"trumanflow {__version__}")
    p.add_argument("--debug", action="store_true", help="show tracebacks")
    sub = p.add_subparsers(dest="cmd", required=True)

    def redaction_opts(x):
        x.add_argument("--keep-field", action="append", metavar="NAME", type=field_arg,
                       help="request field whose value is not secret")
        x.add_argument("--redact-field", action="append", metavar="NAME", type=field_arg,
                       help="field whose value is secret: hide it everywhere in the tape")
        x.add_argument("--key-file", metavar="PATH", help="where to write the tape's key (default: "
                       "~/.trumanflow/keys/<tape_id>.key)")
        x.add_argument("--hash-secrets", action="store_true",
                       help="also hash password, otp, pin, cvv and cvc fields so they can be compared")

    r = sub.add_parser("record", help="record a flow in Chrome into a redacted tape")
    r.add_argument("name", help="tape name (saved in --dir) or a path")
    r.add_argument("--dir", default="tapes", help="where named tapes go (default: tapes/)")
    r.add_argument("--start-url", help="open this URL once the recorder is attached")
    r.add_argument("--attach", type=int, metavar="PORT", help="record a Chrome you started with --remote-debugging-port "
                   "(and --user-data-dir: since Chrome 136 the port is ignored on the default profile)")
    r.add_argument("--chrome", help="path to Chrome or Chromium")
    r.add_argument("--headless", action="store_true")
    r.add_argument("--no-netlog", action="store_true", help="skip Chrome's NetLog (no completeness check)")
    r.add_argument("--no-redact", action="store_true", help="keep every secret in the tape (never share it)")
    r.add_argument("--keep-raw", action="store_true", help="keep the raw log, NetLog and profile in <tape>/.raw")
    redaction_opts(r)

    def replay_opts(x):
        x.add_argument("tape", help="tape directory or any .har file (DevTools, Playwright)")
        x.add_argument("--strict", action="store_true",
                       help="values must match the recording (by keyed hash), or the request is not in replay")
        x.add_argument("--loose-query", action="store_true",
                       help="serve the closest recording when the query differs, and report it")
        x.add_argument("--ignore-param", action="append", metavar="NAME", help="query parameter to ignore when matching")
        x.add_argument("--ignore-field", action="append", metavar="NAME", type=field_arg,
                       help="body field to ignore when comparing")
        x.add_argument("--background", metavar="REGEX", help="URLs that are background (never steps), like analytics")
        x.add_argument("--key-file", metavar="PATH", help="the tape's key (or set TRUMANFLOW_KEY)")
        x.add_argument("--latency", choices=["none", "recorded"], default="none",
                       help="recorded: answer each request after its recorded time (capped at 10 s)")
        x.add_argument("--report", metavar="FILE", help="write the JSON report here")
        x.add_argument("--ignore", metavar="REGEX", help="leave URLs matching this out of the report entirely (they're "
                       "still answered); --background instead keeps them listed as background, never steps")
        x.add_argument("--quiet", action="store_true", help="don't print each request")

    def browser_opts(x):
        x.add_argument("--attach", type=int, metavar="PORT", help="replay inside the agent's own Chrome (no DNS block "
                       "there; see the README)")
        x.add_argument("--port", type=int, help="debugging port for the Chrome trumanflow starts")
        x.add_argument("--chrome", help="path to Chrome or Chromium")
        x.add_argument("--passthrough", action="store_true", help="let requests that are not on the tape go out")
        x.add_argument("--start-url", help="URL to open (default: where the recording started)")

    b = sub.add_parser("browser", help="open Chrome with every request answered from the tape")
    replay_opts(b)
    browser_opts(b)
    b.add_argument("--headless", action="store_true")

    s = sub.add_parser("serve", help="HTTP replay server for API agents")
    replay_opts(s)
    s.add_argument("--port", type=int, default=8787)
    s.add_argument("--origin", help="which recorded origin / maps to (default: where the recording started)")
    s.add_argument("--no-rewrite", action="store_true", help="don't rewrite recorded URLs in responses")

    u = sub.add_parser("run", help="run an agent against the replay and report where its run first differs")
    replay_opts(u)
    browser_opts(u)
    u.add_argument("--fail-on", metavar="KINDS", help="exit 1 when these occur: a comma list of " + ", ".join(KINDS)
                   + ", or any (all of them) / none (default: none). `folded`: reads not on the tape that were "
                   "folded as typing; `secrets`: secret fields on writes that weren't compared")
    u.add_argument("--mode", choices=["browser", "http", "both"], default="both",
                   help="browser: a replay Chrome; http: an HTTP server for HTTP clients; both (default)")
    u.add_argument("--headed", action="store_true", help="show the replay Chrome (default: headless)")
    u.add_argument("--origin", help="for the HTTP replay: which recorded origin / maps to")
    u.add_argument("--timeout", type=float, help="kill the agent after this many seconds")
    u.epilog = "Put the agent command after --, e.g. trumanflow run tapes/login -- python my_agent.py"

    c = sub.add_parser("check", help="show the completeness check of a recorded tape")
    c.add_argument("tape")
    c.add_argument("--show", type=int, default=20)

    sc = sub.add_parser("scan", help="a second, independent look for anything that still looks secret (exit 1 if "
                        "found)")
    sc.add_argument("tape", help="tape directory or .har file")
    sc.add_argument("--show", type=int, default=50)
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--min-severity", choices=["low", "medium", "high"], default="medium",
                    help="report findings at or above this severity (default: medium)")
    sc.add_argument("--allow", metavar="REGEX", help="drop findings whose value or location matches this")

    rd = sub.add_parser("redact", help="turn any HAR (DevTools, Playwright) into a redacted tape")
    rd.add_argument("har")
    rd.add_argument("out", help="output tape directory")
    redaction_opts(rd)

    k = sub.add_parser("key", help="print a tape's key, for a CI secret (TRUMANFLOW_KEY)")
    k.add_argument("tape")
    k.add_argument("--key-file", metavar="PATH", help=argparse.SUPPRESS)
    u.usage = u.format_usage().replace("usage: ", "", 1).strip() + " -- COMMAND [ARG ...]"  # S4
    return p


COMMANDS = {"record": cmd_record, "browser": cmd_browser, "serve": cmd_serve, "run": cmd_run, "check": cmd_check,
            "scan": cmd_scan, "redact": cmd_redact, "key": cmd_key}
INPUT_ERRORS = (UsageError, chrome.ChromeNotFound, FileNotFoundError, FileExistsError, IsADirectoryError,
                NotADirectoryError, PermissionError, ValueError, KeyError, RuntimeError, re.error)


def main(argv: list[str] | None = None) -> int:
    try:  # status lines must reach a pipe (CI logs, wrappers waiting for READY) as they happen
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
    command: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    debug = "--debug" in argv
    argv = [x for x in argv if x != "--debug"]
    a = build_parser().parse_args(argv)
    a.command = command
    try:
        a.fail_on_kinds = _fail_on(getattr(a, "fail_on", None))
        fn = COMMANDS[a.cmd]
        return asyncio.run(fn(a)) if asyncio.iscoroutinefunction(fn) else fn(a)
    except KeyboardInterrupt:
        return 130
    except INPUT_ERRORS as e:
        if debug:
            traceback.print_exc()
        msg = str(e) if not isinstance(e, KeyError) else f"missing field {e} in the input"
        tapes = {getattr(a, n, None) for n in ("tape", "har")} - {None}
        if isinstance(e, FileNotFoundError) and e.filename and any(
                os.path.abspath(str(e.filename)) == os.path.abspath(t) for t in tapes):
            msg = f"no tape at {e.filename} (expected a tape folder or a .har file)"
        err(f"trumanflow: {msg}")
        return 2
    except Exception as e:  # noqa: BLE001  (never exit 1 on a crash: 1 means "--fail-on kind occurred")
        if debug:
            traceback.print_exc()
        err(f"trumanflow: internal error: {e!r} (run with --debug for the traceback)")
        return 3


if __name__ == "__main__":
    sys.exit(main())
