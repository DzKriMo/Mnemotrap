"""Attacks on the trap, each with its own accounts and source address.

    python traps.py --keepers 4 --drifters 4 [--returners 1] [--clerks 1]
                    [--first 1] [--parallel 8] [--seed 0]

Accounts exist for 30 runs per lab, and a run finds the bait of earlier runs
with the same accounts. So every run of a recording needs its own number:
continue with --first.
"""

from __future__ import annotations

import argparse
import random
import time
from concurrent.futures import ThreadPoolExecutor

import forager
from session import ADDRESS_POOL, Session

STAGGER = 1.0
"""Seconds between the first logins, which sshd limits."""
SECOND_ADDRESS = 60
"""Distance in the pool between the two addresses of a returner."""


def run(position: int, number: int, name: str, seed: int) -> None:
    time.sleep(STAGGER * position)
    choice = random.Random(f"{seed}-{number}")
    session = Session(name, ADDRESS_POOL[number - 1], is_verbose=False)
    team = f"{number:02d}"
    try:
        if name == "returner":
            later = Session(name, ADDRESS_POOL[number - 1 + SECOND_ADDRESS], is_verbose=False)
            forager.returner(session, team, choice, later)
            later.close()
        else:
            getattr(forager, name)(session, team, choice)
    finally:
        session.close()
    print(f"{name:9} {number:2} {session.source:12} {session.count:3} actions", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run attacks on the trap.")
    kinds = ("keeper", "drifter", "returner", "clerk")
    for kind in kinds:
        parser.add_argument(f"--{kind}s", type=int, default=0)
    parser.add_argument("--first", type=int, default=1)
    parser.add_argument("--parallel", type=int, default=8)
    parser.add_argument("--seed", type=int, default=0)
    options = parser.parse_args()

    names = [kind for kind in kinds for _ in range(getattr(options, f"{kind}s"))]
    random.Random(options.seed).shuffle(names)  # no kind always goes first
    with ThreadPoolExecutor(options.parallel) as pool:
        runs = [
            pool.submit(run, index % options.parallel, options.first + index, name, options.seed)
            for index, name in enumerate(names)
        ]
    for finished in runs:
        finished.result()


if __name__ == "__main__":
    main()
