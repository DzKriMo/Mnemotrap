"""Scripted attacks.

    python attacks.py NAME       run one attack
    python attacks.py all        run the development attacks, one after another
    python attacks.py heldout    run the held-out attacks, one after another
    python attacks.py parallel   run the long attacks, two of each at once

The mapping rules are developed against the first group. The held-out group is
only for measuring them: do not adjust a rule because of what it shows.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import development
import heldout
import parallel
from session import ADDRESS_POOL, Session

ATTACKS = development.ATTACKS | heldout.ATTACKS | parallel.ATTACKS
GROUPS = {
    "all": list(development.ATTACKS),
    "heldout": list(heldout.ATTACKS),
    "parallel": list(parallel.ATTACKS) * 2,
}


def run(name: str, attack: Callable[[Session], None], source: str) -> None:
    session = Session(name, source)
    try:
        attack(session)
    finally:
        session.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run scripted attacks.")
    parser.add_argument("attack", choices=[*GROUPS, *ATTACKS])
    chosen = parser.parse_args().attack
    names = GROUPS.get(chosen, [chosen])
    with ThreadPoolExecutor(len(names) if chosen == "parallel" else 1) as pool:
        runs = [
            pool.submit(run, name, ATTACKS[name], source)
            for name, source in zip(names, ADDRESS_POOL, strict=False)
        ]
    for finished in runs:
        finished.result()


if __name__ == "__main__":
    main()
