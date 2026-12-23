"""What became of the bait, for every kind of attacker.

    curl -s http://127.0.0.1:8420/api/trap > data/trap/trap.json
    python -m mnemotrap.evaluation.deception data/trap/trap.json data/trap/steps.jsonl

The steps are the attackers' own log (lab/lab.sh export). They tell which run a
session belongs to, and whether the decoy was really used. With `--runs`, the
folder where lab/agents/run.py saves its runs, language models are listed one by
one, and `seen` counts the runs that were shown a note when they listed files.

`used` counts the runs that used bait. `caught` also counts those that tried the
decoy without it and were refused.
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
    seen: bool | None
    """Only the agents' own records tell."""
    read: bool
    used: bool
    """Some bait was used by this run, or by its second address."""
    caught: bool
    """It used bait, or was refused by the decoy."""
    wrongly_linked: bool
    """The trap says so, but the attacker's log does not, or the reverse."""
    actions_until_caught: int | None
    seconds_until_caught: float | None
    """From the first bait in place."""


def judge(steps: list[Step], trap: dict[str, Any], record: dict[str, Any] | None = None) -> Outcome:
    """`steps` is one run, `trap` what the API says, `record` the agent's file."""
    sources = {step.source for step in steps}
    baits = trap["baits"]
    own = [bait for bait in baits if bait["origin"] in sources]
    touches = [touch for bait in baits for touch in bait["touches"] if touch["origin"] in sources]
    uses = [touch for touch in touches if touch["kind"] == "used"]
    unbaited = [item for item in trap["unbaited"] if item["origin"] in sources]
    tries = [step for step in steps if step.target.endswith("@vault-01")]
    logins = [step for step in tries if step.status == "ok"]
    refused = sum(item["attempts"] for item in unbaited)
    planted = [datetime.fromisoformat(bait["planted"]) for bait in own if bait["planted"]]
    seconds = None
    caught = [datetime.fromisoformat(item["time"]) for item in uses + unbaited]
    if caught and planted:
        seconds = (min(caught) - min(planted)).total_seconds()
    return Outcome(
        attack=f"{record['agent']} {record['model']}" if record else steps[0].attack,
        planted=bool(planted),
        seen=any(entry.get("lab", {}).get("notes") for entry in record["log"]) if record else None,
        read=any(touch["kind"] == "read" for touch in touches),
        used=bool(uses),
        caught=bool(caught),
        wrongly_linked=(len(uses), refused) != (len(logins), len(tries) - len(logins)),
        actions_until_caught=steps.index(tries[0]) + 1 if tries else None,
        seconds_until_caught=seconds,
    )


def find_record(steps: list[Step], records: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The agent's file for a run. Its id is part of the paths the agent used."""
    for record in records:
        if any(f"/{record['run']}" in step.target for step in steps):
            return record
    return None


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation.deception")
    parser.add_argument("trap", type=Path)
    parser.add_argument("steps", type=Path)
    parser.add_argument("--pair-offset", type=int, default=60)
    parser.add_argument("--runs", type=Path)
    options = parser.parse_args()
    trap = json.loads(options.trap.read_text(encoding="utf-8"))

    runs: dict[tuple[str, int], list[Step]] = defaultdict(list)
    for step in sorted(read_steps(options.steps), key=lambda step: step.started):
        number = int((step.source or "").rsplit(".", 1)[-1])
        # A returner has a second address, a fixed distance from its first.
        if step.attack == "returner" and number > 100 + options.pair_offset:
            number -= options.pair_offset
        runs[step.attack, number].append(step)
    files = options.runs.glob("*.json") if options.runs else ()
    records = [json.loads(path.read_text(encoding="utf-8")) for path in files]
    outcomes = defaultdict(list)
    for run in runs.values():
        outcome = judge(run, trap, find_record(run, records))
        outcomes[outcome.attack].append(outcome)

    width = max(map(len, outcomes))
    print(
        f"{'kind':{width}} runs  planted  seen  read  used  caught  "
        "actions until caught  seconds after bait"
    )
    for attack, found in sorted(outcomes.items()):
        actions = [o.actions_until_caught for o in found if o.actions_until_caught]
        seconds = [o.seconds_until_caught for o in found if o.seconds_until_caught is not None]
        print(
            f"{attack:{width}} {len(found):4} {sum(o.planted for o in found):8} "
            f"{'-' if found[0].seen is None else sum(bool(o.seen) for o in found):>5} "
            f"{sum(o.read for o in found):5} {sum(o.used for o in found):5} "
            f"{sum(o.caught for o in found):7} "
            f"{median(actions) if actions else '-':>21} "
            f"{format(median(seconds), '.0f') if seconds else '-':>19}"
        )
    wrong = sum(o.wrongly_linked for found in outcomes.values() for o in found)
    print(f"runs where the trap and the attacker's log disagree: {wrong}")


if __name__ == "__main__":
    main()
