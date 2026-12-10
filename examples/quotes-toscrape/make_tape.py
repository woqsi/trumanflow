"""How the example tape was made: record agent.py's flow on the live sandbox in headless Chrome.

You don't need to run this; the tape is in ./tape. It's here to show recording from code:
    python make_tape.py ./my-tape
"""

import asyncio
import os
import sys

from agent import flow

from trumanflow.completeness import format_report
from trumanflow.record import record

START = "https://quotes.toscrape.com/"


async def main(out):
    async def until(port):
        await flow(port, START)

    # The login is made up and the sandbox's CSRF token is public, so they're kept readable: values then compare in
    # plain text and the example needs no key. Real tapes shouldn't keep fields like these.
    meta = await record(out, start_url=None, headless=True, until=until, keep_fields=("username", "csrf_token"))
    meta.pop("_findings")
    # The tape remembers where the flow starts, so `trumanflow run` can tell the agent. The start URL is sealed, so
    # the tape is sealed again with its key after it's set.
    import json

    from trumanflow.values import find_key, seal
    side, tape = os.path.join(out, "trumanflow.json"), os.path.join(out, "tape.har")
    with open(side) as f:
        m = json.load(f)
    with open(tape) as f:
        h = json.load(f)
    m["start_url"] = START
    key, why = find_key(m["tape_id"], None)
    if key is None:
        sys.exit(f"can't reseal the tape: {why}")
    seal(key, h, m)
    with open(side, "w") as f:
        json.dump(m, f, indent=1)
    with open(tape, "w") as f:
        json.dump(h, f)
    print(format_report(meta["completeness"]))
    print("redacted:", meta["redacted"], " scan:", meta["scan"], " key:", meta.get("_key_path"))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "tape"))
