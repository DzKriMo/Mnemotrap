"""Compare the live system with an offline replay of the same archive.

    python -m mnemotrap.evaluation.live ARCHIVE --inventory lab/inventory.yaml \\
        --api http://localhost:8420

Transport, restarts and the wall clock must not change a result, so both have to
agree on every session and every action.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from mnemotrap.inventory import Inventory
from mnemotrap.pipeline import Pipeline, replay

FIELDS = ("verb", "target", "status", "host", "rule")


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation.live")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--api", default="http://localhost:8420")
    options = parser.parse_args()

    def get(path: str) -> Any:
        with urlopen(f"{options.api}/api/{path}") as response:
            return json.load(response)

    pipeline = Pipeline(Inventory.load(options.inventory))
    replay(pipeline, options.archive)
    offline = {
        session.id: [
            tuple(str(getattr(action, name)) for name in FIELDS) for action in session.actions
        ]
        for session in pipeline.sessioniser.sessions
    }
    live = {
        row["id"]: [
            tuple(action[name] for name in FIELDS)
            for action in get(f"sessions/{row['id']}")["actions"]
        ]
        for row in get("sessions")
    }
    differing = [key for key in offline.keys() | live.keys() if offline.get(key) != live.get(key)]
    print(f"offline: {len(offline)} sessions, {sum(map(len, offline.values()))} actions")
    print(f"live:    {len(live)} sessions, {sum(map(len, live.values()))} actions")
    for key in sorted(differing):
        ours, theirs = offline.get(key, []), live.get(key, [])
        print(f"differs: {key}, offline {len(ours)}, live {len(theirs)}")
        for line in sorted(set(ours) ^ set(theirs)):
            print(f"  {'offline' if line in ours else 'live'} only: {' '.join(line)}")
        if sorted(ours) == sorted(theirs):
            print("  same actions in another order")
    raise SystemExit(bool(differing))


if __name__ == "__main__":
    main()
