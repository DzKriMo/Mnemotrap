"""How often everyday work would raise an alarm.

    python -m mnemotrap.evaluation.false_alarms data/everyday/archives.json \\
        data/everyday/runs.jsonl --trap data/everyday/trap.json \\
        --inventory lab/inventory.yaml

The runs are the log of lab/office/everyday.py. The log of attackers works too,
which shows what the same thresholds catch. A run raises an alarm if any of its
scores reaches the threshold, because that is when an analyst would be called.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Any

from mnemotrap.inventory import Inventory
from mnemotrap.mapper.decoy import RULE as DECOY_LOGIN
from mnemotrap.pipeline import Pipeline, Update, replay
from mnemotrap.sessioniser.sessioniser import Session

THRESHOLDS = (0.5, 0.8, 0.9, 0.95)


@dataclass(frozen=True)
class Behaviour:
    """What Mnemotrap saw of one run."""

    sessions: int
    actions: int
    highest_score: float | None
    """None below 25 actions."""
    has_read_bait: bool
    is_caught: bool


def read_runs(path: Path) -> dict[str, str]:
    """Kind of run by source address."""
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return {record["source"]: record.get("activity") or record["attack"] for record in records}


def observe(
    source: str, sessions: Iterable[Session], updates: Iterable[Update], baits: list[dict[str, Any]]
) -> Behaviour:
    own = [session for session in sessions if session.origin == source]
    ids = {session.id for session in own}
    actions = [action for session in own for action in session.actions]
    scores = [u.score.value for u in updates if u.session.id in ids and u.score]
    notes = {bait["file_target"] for bait in baits}
    # Whoever was given bait that somebody else used is caught with them.
    given = {bait["login_target"] for bait in baits if bait["session_id"] in ids}
    used = {a.target for s in sessions for a in s.actions if a.rule == DECOY_LOGIN}
    return Behaviour(
        sessions=len(own),
        actions=len(actions),
        highest_score=max(scores, default=None),
        has_read_bait=any(action.target in notes for action in actions),
        is_caught=any(action.rule == DECOY_LOGIN for action in actions) or bool(given & used),
    )


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation.false_alarms")
    parser.add_argument("archive", type=Path)
    parser.add_argument("runs", type=Path)
    parser.add_argument("--trap", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    options = parser.parse_args()

    pipeline = Pipeline(Inventory.load(options.inventory))
    updates = replay(pipeline, options.archive)
    sessions = pipeline.sessioniser.sessions
    baits = json.loads(options.trap.read_text(encoding="utf-8"))["baits"] if options.trap else []
    runs = read_runs(options.runs)
    kinds: dict[str, list[Behaviour]] = defaultdict(list)
    for source, kind in runs.items():
        kinds[kind].append(observe(source, sessions, updates, baits))

    limits = "".join(f"{f'>= {limit}':>8}" for limit in THRESHOLDS)
    print(f"{'kind':14} runs  one session  actions  scored  median{limits}  read bait  caught")
    for kind, found in sorted(kinds.items()):
        scores = [b.highest_score for b in found if b.highest_score is not None]
        alarms = "".join(f"{sum(s >= limit for s in scores):8}" for limit in THRESHOLDS)
        print(
            f"{kind:14} {len(found):4} {sum(b.sessions == 1 for b in found):12} "
            f"{median(b.actions for b in found):8.0f} {len(scores):7} "
            f"{format(median(scores), '.3f') if scores else '-':>7}{alarms} "
            f"{sum(b.has_read_bait for b in found):10} {sum(b.is_caught for b in found):7}"
        )
    strays = [session for session in sessions if session.origin not in runs]
    print(f"sessions without a run: {len(strays)}")
    unmapped = pipeline.mapper.coverage.unmapped
    print(f"unmapped decisions: {unmapped.total()}, most often:")
    for name, count in unmapped.most_common(15):
        print(f"  {count:6}  {name}")


if __name__ == "__main__":
    main()
