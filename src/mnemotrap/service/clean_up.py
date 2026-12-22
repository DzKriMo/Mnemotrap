"""Switches the trap off and waits until no bait is left on any host.

    python -m mnemotrap.service.clean_up

The actuator has to be running, since it does the work.
"""

from __future__ import annotations

import sys
import time

from mnemotrap.service.settings import Settings
from mnemotrap.service.store import Store

PATIENCE = 60.0


def main() -> None:
    store = Store(Settings.from_environment().database_url)
    store.open()
    try:
        store.traps.set_mode("off")
        deadline = time.monotonic() + PATIENCE
        while store.traps.count_in_place():
            if time.monotonic() > deadline:
                left = ", ".join(f"{bait['id']} on {bait['host']}" for bait in store.traps.open())
                sys.exit(f"these hosts did not confirm, clean them by hand: {left}")
            time.sleep(0.5)
    finally:
        store.close()


if __name__ == "__main__":
    main()
