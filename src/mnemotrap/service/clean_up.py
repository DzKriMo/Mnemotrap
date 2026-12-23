"""Switches the trap off and waits until no bait is left on any host.

    python -m mnemotrap.service.clean_up

The actuator has to be running, since it does the work.
"""

from __future__ import annotations

import sys
import time

from mnemotrap.service.settings import Settings
from mnemotrap.service.store import Store
from mnemotrap.service.traps import TrapStore

PATIENCE = 60.0
"""Seconds without any bait being removed, after which the rest is given up."""


def remove_all(traps: TrapStore, patience: float = PATIENCE) -> list[str]:
    """Returns the bait that is still there because its host did not confirm."""
    traps.set_mode("off")
    fewest, deadline = traps.count_in_place(), time.monotonic() + patience
    while count := traps.count_in_place():
        if count < fewest:
            fewest, deadline = count, time.monotonic() + patience
        elif time.monotonic() > deadline:
            return [f"{bait['id']} on {bait['host']}" for bait in traps.open()]
        time.sleep(0.5)
    return []


def main() -> None:
    store = Store(Settings.from_environment().database_url)
    store.open()
    try:
        if left := remove_all(store.traps):
            sys.exit(f"these hosts did not confirm, clean them by hand: {', '.join(left)}")
    finally:
        store.close()


if __name__ == "__main__":
    main()
