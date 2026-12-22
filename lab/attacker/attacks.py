"""Scripted attacks.

    python attacks.py NAME      run one attack
    python attacks.py all       run the development attacks
    python attacks.py heldout   run the held-out attacks

The mapping rules are developed against the first group. The held-out group is
only for measuring them: do not adjust a rule because of what it shows.
"""

from __future__ import annotations

import argparse

import development
import heldout
from session import Session

GROUPS = {"all": development.ATTACKS, "heldout": heldout.ATTACKS}
ATTACKS = development.ATTACKS | heldout.ATTACKS


def main() -> None:
    parser = argparse.ArgumentParser(description="Run scripted attacks.")
    parser.add_argument("attack", choices=[*GROUPS, *ATTACKS])
    chosen = parser.parse_args().attack
    for name, attack in GROUPS.get(chosen, {chosen: ATTACKS.get(chosen)}).items():
        print(f"== {name}")
        session = Session(name)
        try:
            attack(session)
        finally:
            session.close()


if __name__ == "__main__":
    main()
