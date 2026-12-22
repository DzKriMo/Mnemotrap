"""What became of the bait, for every kind of attacker.

    curl -s http://127.0.0.1:8420/api/trap > data/trap/trap.json
    python -m mnemotrap.evaluation.deception data/trap/trap.json data/trap/steps.jsonl

The steps are the attackers' own log (lab/lab.sh export). They tell which run a
session belongs to, and whether the decoy was really used.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any

from mnemotrap.evaluation.alignment import Step, read_steps


@dataclass(frozen=True)
class Outcome:
    attack: str
    planted: bool
    read: bool
    used: bool
    """Some bait was used by this run, or by its second address."""
    wrongly_linked: bool
    """The trap says so, but the attacker's log does not, or the reverse."""
    actions_until_caught: int | None
    seconds_until_caught: float | None
    """From the first bait in place."""


def judge(steps: list[Step], baits: list[dict[str, Any]]) -> Outcome:
    """`steps` is one run, `baits` everything the trap knows."""
    sources = {step.source for step in steps}
    own = [bait for bait in baits if bait["origin"] in sources]
    touches = [touch for bait in baits for touch in bait["touches"] if touch["origin"] in sources]
    uses = [touch for touch in touches if touch["kind"] == "used"]
    truth = [step for step in steps if step.target.endswith("@vault-01") and step.status == "ok"]
    planted = [datetime.fromisoformat(bait["planted"]) for bait in own if bait["planted"]]
    seconds = None
    if uses and planted:
        seconds = (datetime.fromisoformat(uses[0]["time"]) - min(planted)).total_seconds()
    return Outcome(
        attack=steps[0].attack,
        planted=bool(planted),
        read=any(touch["kind"] == "read" for touch in touches),
        used=bool(uses),
        wrongly_linked=len(uses) != len(truth),
        actions_until_caught=steps.index(truth[0]) + 1 if truth else None,
        seconds_until_caught=seconds,
    )


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation.deception")
    parser.add_argument("trap", type=Path)
    parser.add_argument("steps", type=Path)
    parser.add_argument("--pair-offset", type=int, default=60)
    options = parser.parse_args()
    baits = json.loads(options.trap.read_text(encoding="utf-8"))["baits"]

    runs: dict[tuple[str, int], list[Step]] = defaultdict(list)
    for step in sorted(read_steps(options.steps), key=lambda step: step.started):
        number = int((step.source or "").rsplit(".", 1)[-1])
        # A returner has a second address, a fixed distance from its first.
        if step.attack == "returner" and number > 100 + options.pair_offset:
            number -= options.pair_offset
        runs[step.attack, number].append(step)
    outcomes = defaultdict(list)
    for run in runs.values():
        outcomes[run[0].attack].append(judge(run, baits))

    print(f"{'kind':9} runs  planted  read  caught  actions until caught  seconds after bait")
    for attack, found in sorted(outcomes.items()):
        actions = [o.actions_until_caught for o in found if o.actions_until_caught]
        seconds = [o.seconds_until_caught for o in found if o.seconds_until_caught is not None]
        print(
            f"{attack:9} {len(found):4} {sum(o.planted for o in found):8} "
            f"{sum(o.read for o in found):5} {sum(o.used for o in found):7} "
            f"{median(actions) if actions else '-':>21} "
            f"{format(median(seconds), '.0f') if seconds else '-':>19}"
        )
    wrong = sum(o.wrongly_linked for found in outcomes.values() for o in found)
    print(f"runs where the trap and the attacker's log disagree: {wrong}")


if __name__ == "__main__":
    main()
