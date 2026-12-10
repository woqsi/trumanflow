"""A raw-socket HTTP agent for `trumanflow run --mode http`: sends hand-written requests the stdlib won't send
(a bad Content-Length, odd bytes) and records exactly what came back.

    python raw_http_agent.py SCRIPT.json --out results.json

SCRIPT.json is a list of {"raw": "GET /x HTTP/1.1\\r\\nHost: h\\r\\n\\r\\n"}. Each result is {"status_line",
"headers": [[name, value]], "error"}. A dropped connection or no answer within 5 s is an error.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from urllib.parse import urlsplit


def send(host: str, port: int, raw: bytes) -> dict:
    out = {"status_line": None, "headers": [], "error": None}
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(raw)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        out["error"] = repr(e)
        return out
    if not data:
        out["error"] = "connection closed with no response"
        return out
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    lines = head.split("\r\n")
    out["status_line"] = lines[0]
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out["headers"].append([k.strip(), v.strip()])
        else:
            out["headers"].append([line, None])
    return out


def main():
    script = json.load(open(sys.argv[1]))
    dest = sys.argv[sys.argv.index("--out") + 1]
    u = urlsplit(os.environ["TRUMANFLOW_BASE_URL"])
    res = [send(u.hostname, u.port, step["raw"].encode("latin-1")) for step in script]
    with open(dest, "w") as f:
        json.dump(res, f)


if __name__ == "__main__":
    main()
