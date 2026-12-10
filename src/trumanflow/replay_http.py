"""HTTP replay for API agents: a plain server on 127.0.0.1 that answers from the tape.

    http://127.0.0.1:<port>/path            -> the tape's main origin + /path
    http://127.0.0.1:<port>/_tf/<host>/path -> https://<host>/path (any other origin on the tape)

It also works as a plain-HTTP proxy (absolute URLs in the request line). Absolute URLs to recorded origins in
text responses are rewritten to the local server, so an agent that follows links stays inside the replay.
"""

from __future__ import annotations

import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .tape import Tape, not_in_replay, preflight_ok
from .values import effective_method

TEXT_MIME = ("text/", "json", "javascript", "xml")


class HTTPReplay:
    def __init__(self, tape: Tape, port: int = 0, origin: str | None = None, rewrite: bool = True, log=None):
        self.tape = tape
        self.origin = (origin or tape.default_origin() or "http://localhost").rstrip("/").lower()
        self.rewrite = rewrite
        self.log = log
        self.errors: list[dict] = []
        fault = os.environ.get("TRUMANFLOW_FAULT_URL")  # test-only
        self.fault = re.compile(fault) if fault else None
        replay = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):  # quiet
                pass

            def _any(self):
                replay._serve(self)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _any

            def __getattr__(self, name):
                # Any other method (PROPFIND, PURGE, ...) goes through the tape too, so an unrecorded one is
                # off-script in the report rather than the server's own 501 (QA r5 item 12)
                if name.startswith("do_") and len(name) > 3:
                    return self._any
                raise AttributeError(name)

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread: threading.Thread | None = None

    def start(self):
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def local_url(self, origin: str) -> str:
        origin = origin.lower()
        if origin == self.origin:
            return self.base_url
        return f"{self.base_url}/_tf/{urlsplit(origin).netloc}"

    def target_url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        m = re.match(r"^/_tf/([^/]+)(/.*)?$", path)
        if m:
            host = m.group(1).lower()
            scheme = next((urlsplit(o).scheme for o in self.tape.origins if urlsplit(o).netloc == host), "https")
            return f"{scheme}://{host}{m.group(2) or '/'}"
        return self.origin + path

    def _rewrite(self, body: bytes, mime: str) -> bytes:
        if not self.rewrite or not any(t in mime.lower() for t in TEXT_MIME):
            return body
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return body
        for o in sorted(self.tape.origins, key=len, reverse=True):
            text = text.replace(o, self.local_url(o))
            text = text.replace(o.replace("/", "\\/"), self.local_url(o).replace("/", "\\/"))
            # protocol-relative links: //host/path
            host = urlsplit(o).netloc
            local = self.local_url(o)
            text = re.sub(r'(?<![:\w/])//' + re.escape(host) + r'(?=[/"\'?#\s)]|$)', local, text)
        return text.encode("utf-8")

    def _serve(self, h: BaseHTTPRequestHandler):
        url = self.target_url(h.path)
        mime = h.headers.get("Content-Type", "")
        try:
            try:
                n = int(h.headers.get("Content-Length") or 0)
            except ValueError:
                raise ValueError("the request's Content-Length isn't a number") from None
            raw = h.rfile.read(n) if n > 0 else b""
            body = raw.decode("utf-8", "replace") if h.command not in ("GET", "HEAD") else None
            if self.fault and self.fault.search(url):
                raise RuntimeError("fault injected by TRUMANFLOW_FAULT_URL")
            resp = self.tape.match(effective_method(h.command, dict(h.headers)), url, body, mime, None, via="http")
            if resp is None and h.command == "OPTIONS":
                resp = preflight_ok(dict(h.headers.items()))
            if resp is None:
                resp = not_in_replay(h.command, url)
        except Exception as e:  # noqa: BLE001  (never leave the agent waiting: answer 502 and say why)
            self.errors.append({"url": self.tape.safe_url(url), "error": f"{h.command}: {e}", "severity": "error"})
            msg = f"trumanflow: replay error for {h.command} {self.tape.safe_url(url)}: {e}\n".encode()
            h.send_response(502, "Replay Error")
            h.send_header("Content-Type", "text/plain; charset=utf-8")
            h.send_header("Content-Length", str(len(msg)))
            h.end_headers()
            h.wfile.write(msg)
            return
        if self.log:
            note = {-1: "  (not in replay)", -2: "  (background, not on the tape)"}.get(resp.entry_index, "")
            self.log(f"{resp.status} {h.command} {self.tape.safe_url(url)[:110]}{note}")
        if resp.latency:
            time.sleep(resp.latency)
        ctype = next((v for k, v in resp.headers if k.lower() == "content-type"), "")
        payload = self._rewrite(resp.body, ctype)
        phrase = (resp.status_text or "").encode("latin-1", "replace").decode("latin-1")
        if re.search(r"[\r\n]", phrase):
            phrase = ""
        h.send_response(resp.status, phrase or None)
        for k, v in resp.headers:
            kl = k.lower()
            # Never write a header that could split the response (a CR/LF in a recorded header could inject a
            # Set-Cookie) or that HTTP can't carry: drop it, as browser mode does, and say so.
            if re.search(r"[\r\n\0]", k + v) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k):
                self.errors.append({"url": self.tape.safe_url(url), "error": f"dropped a recorded header Chrome "
                                    f"and HTTP refuse: {k[:40]!r}", "severity": "warning"})
                continue
            try:
                v.encode("latin-1")
            except UnicodeEncodeError:
                v = v.encode("latin-1", "replace").decode("latin-1")
            if kl in ("date", "server"):
                continue
            if kl == "set-cookie":  # served over plain http on localhost
                v = re.sub(r";\s*(Secure|Domain=[^;]*)", "", v, flags=re.I)
            elif kl in ("location", "content-location"):
                for o in self.tape.origins:
                    if v.lower().startswith(o):
                        v = self.local_url(o) + v[len(o):]
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(payload)))
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(payload)
