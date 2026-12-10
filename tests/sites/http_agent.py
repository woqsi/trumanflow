"""A scripted HTTP agent for `trumanflow run --mode http`: sends a list of requests to TRUMANFLOW_BASE_URL.

    python http_agent.py SCRIPT.json --out results.json

SCRIPT.json is a list of {"method", "path", and optionally "json", "form", "multipart": {"fields": {...},
"files": {...}}, "headers"}. Each result is [status, first 300 chars of body].
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


def build(step: dict) -> tuple[bytes | None, dict]:
    headers = dict(step.get("headers") or {})
    if "json" in step:
        headers.setdefault("Content-Type", "application/json")
        return json.dumps(step["json"], ensure_ascii=False).encode(), headers
    if "raw" in step:
        return step["raw"].encode(), headers
    if "raw_b64" in step:  # bytes that aren't text (a protobuf, a gzip-compressed body)
        import base64
        return base64.b64decode(step["raw_b64"]), headers
    if "form" in step:
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return urllib.parse.urlencode(step["form"]).encode(), headers
    if "multipart" in step:
        b = "----qa" + uuid.uuid4().hex
        parts = []
        for k, v in step["multipart"].get("fields", {}).items():
            parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n')
        for k, (fname, content) in step["multipart"].get("files", {}).items():
            parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"; filename="{fname}"\r\n'
                         f"Content-Type: text/plain\r\n\r\n{content}\r\n")
        parts.append(f"--{b}--\r\n")
        headers["Content-Type"] = f"multipart/form-data; boundary={b}"
        return "".join(parts).encode(), headers
    return None, headers


def main():
    script = json.load(open(sys.argv[1]))
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
    base = os.environ["TRUMANFLOW_BASE_URL"].rstrip("/")
    results = []
    for step in script:
        if "sleep" in step:  # {"sleep": seconds}: wait before the next request
            import time
            time.sleep(step["sleep"])
            continue
        data, headers = build(step)
        req = urllib.request.Request(base + step["path"], data=data, method=step.get("method", "GET"), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                results.append([r.status, r.read().decode("utf-8", "replace")[:300]])
        except urllib.error.HTTPError as e:
            results.append([e.code, e.read().decode("utf-8", "replace")[:300]])
        except Exception as e:  # noqa: BLE001
            results.append(["ERR", repr(e)])
    if out:
        with open(out, "w") as f:
            json.dump(results, f)


if __name__ == "__main__":
    main()
