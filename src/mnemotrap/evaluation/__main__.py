"""Report mapping quality for a recorded run.

python -m mnemotrap.evaluation ARCHIVE STEPS --inventory lab/inventory.yaml
"""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from mnemotrap.evaluation.alignment import Step, align
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import read_archive
from mnemotrap.mapper.mapper import Mapper


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation", description="Mapping quality.")
    parser.add_argument("archive", type=Path)
    parser.add_argument("steps", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    options = parser.parse_args()

    lines = options.steps.read_text(encoding="utf-8").splitlines()
    steps = [Step.model_validate_json(line) for line in lines]
    mapper = Mapper(Inventory.load(options.inventory))
    actions = [action for event in read_archive(options.archive) for action in mapper.map(event)]
    result = align(steps, actions)

    total = Counter(step.verb for step in steps)
    paired = Counter(step.verb for step, _ in result.pairs)
    print("steps with a mapped action")
    for verb, count in total.items():
        print(f"  {verb:15} {paired[verb]:3} of {count}")
    print("accuracy on paired steps")
    for name in ("verb", "target", "status"):
        print(f"  {name:15} {result.accuracy(name):.1%}")
    print("wrong verbs")
    for (true, mapped), count in result.confusion.items():
        if true != mapped:
            print(f"  {true} mapped as {mapped}: {count}")
    print(f"extra actions: {len(result.extra)}")
    for action in result.extra:
        print(f"  {action.time.isoformat()} {action.verb} {action.target} {action.rule}")
    print("missed steps")
    for step in result.missed:
        print(f"  {step.attack}/{step.step} {step.verb} {step.target} {step.status}")


if __name__ == "__main__":
    main()
