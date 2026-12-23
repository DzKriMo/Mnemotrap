"""Everyday work on the lab servers, to find out who is suspected wrongly.

    python everyday.py [--runs 20] [--only admin backup] [--parallel 6]
                       [--first 1] [--seed 0]

Every run has its own address and stands for another day. Its start and end are
appended to /var/log/office/runs.jsonl. Each activity has a range of addresses,
which deploy/known-jobs.yaml refers to. To add runs to a recording, continue behind
the addresses in use with --first.

Nobody here attacks anything, and nobody knows about bait. The exception is
`intruder`, which only runs when asked for.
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
from intruder import intruder

RUN_LOG = Path("/var/log/office/runs.jsonl")
ACTIVITIES = {
    "admin": (people.admin, range(1, 32)),
    "developer": (people.developer, range(33, 64)),
    "backup": (jobs.backup, range(65, 86)),
    "intruder": (intruder, range(86, 96)),  # on the backup machine
    "automation": (jobs.automation, range(97, 128)),
    "monitoring": (jobs.monitoring, range(129, 160)),
    "scanner": (jobs.scanner, range(161, 192)),
    "login_scanner": (jobs.login_scanner, range(193, 224)),
}
"""What each one does, and the last parts of the addresses it comes from."""
EVERYDAY = [name for name in ACTIVITIES if name != "intruder"]
STAGGER = 2.0
"""Seconds between the first starts."""


def work(position: int, number: int, activity: str, seed: int) -> None:
    time.sleep(STAGGER * position)
    desk = Desk(number, random.Random(f"{seed}-{number}"))
    started = datetime.now(UTC)
    error = None
    try:
        ACTIVITIES[activity][0](desk)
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
    parser.add_argument("--only", nargs="+", choices=ACTIVITIES, default=EVERYDAY)
    parser.add_argument("--parallel", type=int, default=6)
    parser.add_argument("--first", type=int, default=1, help="address in each range")
    parser.add_argument("--seed", type=int, default=0)
    options = parser.parse_args()

    runs = []
    for name in options.only:
        numbers = ACTIVITIES[name][1][options.first - 1 :][: options.runs]
        if len(numbers) < options.runs:
            parser.error(f"not enough addresses for {name}")
        runs += [(name, number) for number in numbers]
    random.Random(options.seed).shuffle(runs)
    with ThreadPoolExecutor(options.parallel) as pool:
        for index, (name, number) in enumerate(runs):
            pool.submit(work, index % options.parallel, number, name, options.seed)


if __name__ == "__main__":
    main()
