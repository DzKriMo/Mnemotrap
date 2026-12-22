"""Aligns mapped actions with the attacker's own step log.

Each step is paired with at most one mapped action that happened while the step
was running. Pairing uses time first and then prefers the action that agrees
with the step on most fields, so a wrong verb or status shows up as an error on
a paired step instead of as one missed step plus one extra action.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from pydantic import AwareDatetime, BaseModel

from mnemotrap.actions import Action, Status, Verb

CLOCK_TOLERANCE = timedelta(milliseconds=250)
"""Slack around a step. Must stay below half the pause between steps."""


class Step(BaseModel):
    run_id: str
    attack: str
    step: int
    started: AwareDatetime
    ended: AwareDatetime
    origin: str
    source: str | None = None
    label: str | None = None
    verb: Verb
    target: str
    status: Status
    command: str


def read_steps(path: Path) -> list[Step]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [Step.model_validate_json(line) for line in lines]


@dataclass(frozen=True)
class Alignment:
    pairs: list[tuple[Step, Action]]
    missed: list[Step]
    extra: list[Action]

    def accuracy(self, name: str) -> float:
        """Share of paired steps whose field `name` was mapped correctly."""
        if not self.pairs:
            return 0.0
        return sum(getattr(s, name) == getattr(a, name) for s, a in self.pairs) / len(self.pairs)

    @property
    def confusion(self) -> Counter[tuple[Verb, Verb]]:
        """Counts of (true verb, mapped verb)."""
        return Counter((step.verb, action.verb) for step, action in self.pairs)


def align(steps: Sequence[Step], actions: Sequence[Action]) -> Alignment:
    remaining = sorted(actions, key=lambda action: action.time)
    pairs: list[tuple[Step, Action]] = []
    missed: list[Step] = []
    for step in sorted(steps, key=lambda step: step.started):
        during = [
            action
            for action in remaining
            if step.started - CLOCK_TOLERANCE <= action.time <= step.ended + CLOCK_TOLERANCE
        ]
        if not during:
            missed.append(step)
            continue
        best = max(during, key=lambda action: _agreement(step, action))
        remaining.remove(best)
        pairs.append((step, best))
    return Alignment(pairs=pairs, missed=missed, extra=remaining)


def _agreement(step: Step, action: Action) -> int:
    return sum(
        getattr(step, name) == getattr(action, name) for name in ("target", "verb", "status")
    )
