"""QA 0.1.1 agent for vp_site: replays the person's flow and writes what the page saw.

    python vp_site_agent.py OUT.json [skip-save]
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from driver import Page
from vp_site import flow


async def main(out: str, skip: bool) -> int:
    p = await Page.first(int(os.environ["TRUMANFLOW_CDP_PORT"]))
    vp = await flow(p, os.environ["TRUMANFLOW_START_URL"].rstrip("/"), skip_save=skip)
    with open(out, "w") as f:
        json.dump(vp, f)
    await asyncio.sleep(0.5)
    await p.close()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], "skip-save" in sys.argv[2:])))
