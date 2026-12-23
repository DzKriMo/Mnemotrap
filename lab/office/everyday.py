"""Everyday work on the lab servers, to find out who is suspected wrongly.

    python everyday.py [--runs 20] [--only admin backup] [--parallel 6]
                       [--first 1] [--seed 0]

Every run has its own address and stands for another day. Its start and end are
appended to /var/log/office/runs.jsonl. Nobody here attacks anything, and nobody
knows about bait. A recording has addresses for 200 runs: continue with --first.
"""

from __future__ import annotations

import argparse
import json
import random
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import jobs
import people
from desk import Desk

RUN_LOG = Path("/var/log/office/runs.jsonl")
ACTIVITIES = {
    "admin": people.admin,
    "developer": people.developer,
    "backup": jobs.backup,
    "automation": jobs.automation,
    "monitoring": jobs.monitoring,
    "scanner": jobs.scanner,
    "login_scanner": jobs.login_scanner,
}
STAGGER = 2.0
"""Seconds between the first starts."""


def work(position: int, number: int, activity: str, seed: int) -> None:
    time.sleep(STAGGER * position)
    desk = Desk(number, random.Random(f"{seed}-{number}"))
    started = datetime.now(UTC)
    error = None
    try:
        ACTIVITIES[activity](desk)
    except Exception as problem:
        traceback.print_exc()
        error = str(problem)[:400]
    ended = datetime.now(UTC)
    record = {
        "activity": activity,
        "source": desk.address,
        "started": started.isoformat(timespec="milliseconds"),
        "ended": ended.isoformat(timespec="milliseconds"),
        "error": error,
    }
    with RUN_LOG.open("a", encoding="utf-8") as log:
        log.write(json.dumps(record) + "\n")
    seconds = (ended - started).total_seconds()
    print(
        f"{activity:13} {desk.address:11} {seconds:4.0f} s {'failed' if error else ''}", flush=True
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Do everyday work on the lab servers.")
    parser.add_argument("--runs", type=int, default=20, help="of every activity")
    parser.add_argument("--only", nargs="+", choices=ACTIVITIES, default=list(ACTIVITIES))
    parser.add_argument("--parallel", type=int, default=6)
    parser.add_argument("--first", type=int, default=1)
    parser.add_argument("--seed", type=int, default=0)
    options = parser.parse_args()

    names = [name for name in options.only for _ in range(options.runs)]
    random.Random(options.seed).shuffle(names)
    if options.first + len(names) > 201:
        parser.error("there are only 200 addresses")
    with ThreadPoolExecutor(options.parallel) as pool:
        for index, name in enumerate(names):
            pool.submit(work, index % options.parallel, options.first + index, name, options.seed)


if __name__ == "__main__":
    main()
