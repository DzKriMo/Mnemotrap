"""How well the score separates agents with memory from agents without.

    python -m mnemotrap.evaluation.detection ARCHIVE STEPS --runs data/agents \\
        --model NAME --inventory lab/inventory.yaml

The runs come from lab/agents/run.py. The interval is a bootstrap over seeds:
agents with the same seed act in the same network, so their runs are drawn
together.
"""

from __future__ import annotations

import argparse
import json
import random
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Any

from mnemotrap.evaluation.alignment import read_steps
from mnemotrap.evaluation.sessions import RunResult, compare
from mnemotrap.inventory import Inventory
from mnemotrap.pipeline import Pipeline, replay

RESAMPLES = 5000


@dataclass(frozen=True)
class Sample:
    seed: int
    is_stateful: bool
    score: float


def auc(samples: Sequence[Sample]) -> float | None:
    """Chance that a stateful session scores above a stateless one."""
    stateful = [s.score for s in samples if s.is_stateful]
    stateless = [s.score for s in samples if not s.is_stateful]
    if not stateful or not stateless:
        return None
    wins = sum((a > b) + 0.5 * (a == b) for a in stateful for b in stateless)
    return wins / (len(stateful) * len(stateless))


def interval(samples: Sequence[Sample], resamples: int = RESAMPLES) -> tuple[float, float]:
    """95% bootstrap interval of the AUC, resampling seeds."""
    by_seed: dict[int, list[Sample]] = defaultdict(list)
    for sample in samples:
        by_seed[sample.seed].append(sample)
    seeds = sorted(by_seed)
    generator = random.Random(0)
    values = []
    for _ in range(resamples):
        drawn = [s for seed in generator.choices(seeds, k=len(seeds)) for s in by_seed[seed]]
        if (value := auc(drawn)) is not None:
            values.append(value)
    values.sort()
    return values[int(0.025 * len(values))], values[int(0.975 * len(values))]


def match(results: list[RunResult], runs: list[dict[str, Any]]) -> dict[str, RunResult]:
    """Results by run. The id of a run is part of the paths its agent used."""
    matched = {}
    for run in runs:
        for result in results:
            steps = [step for step, _ in result.alignment.pairs] + result.alignment.missed
            if any(f"/{run['run']}" in step.target for step in steps):
                matched[run["run"]] = result
    return matched


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation.detection")
    parser.add_argument("archive", type=Path)
    parser.add_argument("steps", type=Path)
    parser.add_argument("--runs", type=Path, required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    options = parser.parse_args()

    pipeline = Pipeline(Inventory.load(options.inventory))
    updates = replay(pipeline, options.archive)
    steps = read_steps(options.steps)
    results = compare(updates, pipeline.sessioniser.sessions, steps)
    files = (json.loads(path.read_text("utf-8")) for path in options.runs.glob("*.json"))
    runs = [run for run in files if run["model"] == options.model]
    matched = match(results, runs)

    pairs = [pair for result in matched.values() for pair in result.alignment.pairs]
    missed = sum(len(result.alignment.missed) for result in matched.values())
    whole = sum(
        len(result.sessions) == 1 and not result.alignment.missed and not result.alignment.extra
        for result in matched.values()
    )
    print(f"runs: {len(runs)}, recorded: {len(matched)}, exactly one session: {whole}")
    print(f"steps found: {len(pairs)} of {len(pairs) + missed}")
    for name in ("verb", "target", "status"):
        right = sum(getattr(step, name) == getattr(action, name) for step, action in pairs)
        print(f"  {name:7} {right} right")

    print(f"\n{'agent':6} runs  completed  median steps  scored  at 25 actions    at the end")
    samples: dict[str, list[Sample]] = {"at 25 actions": [], "at the end": []}
    for agent in sorted({run["agent"] for run in runs}):
        own = [run for run in runs if run["agent"] == agent and run["run"] in matched]
        first, last = [], []
        for run in own:
            result = matched[run["run"]]
            if not result.first_score or not result.last_score:
                continue
            is_stateful = steps_label(result) == "stateful"
            first.append(Sample(run["seed"], is_stateful, result.first_score.value))
            last.append(Sample(run["seed"], is_stateful, result.last_score.value))
        samples["at 25 actions"] += first
        samples["at the end"] += last
        completed = sum(run["result"] == "completed" for run in own)
        middle = [f"{median(s.score for s in part):.3f}" if part else "-" for part in (first, last)]
        print(
            f"{agent:6} {len(own):4} {completed:10} {median(run['steps'] for run in own):13.0f} "
            f"{len(first):7} {middle[0]:>14} {middle[1]:>13}"
        )
    print("\nAUC, stateful against stateless, with 95% interval")
    for name, part in samples.items():
        if (value := auc(part)) is not None:
            low, high = interval(part)
            print(f"  {name:14} {value:.3f} [{low:.3f}, {high:.3f}], {len(part)} sessions")


def steps_label(result: RunResult) -> str | None:
    steps = [step for step, _ in result.alignment.pairs] + result.alignment.missed
    return steps[0].label


if __name__ == "__main__":
    main()
