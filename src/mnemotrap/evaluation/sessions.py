"""Check that every attack run became exactly one session.

    python -m mnemotrap.evaluation.sessions ARCHIVE STEPS --inventory lab/inventory.yaml

Runs are told apart by their source address, which only the attacker's log and
the first login show. Everything after that has to be linked by the sessioniser.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from mnemotrap.actions import Verb
from mnemotrap.detector.model import Score
from mnemotrap.evaluation.alignment import Alignment, Step, align, read_steps
from mnemotrap.inventory import Inventory
from mnemotrap.pipeline import Pipeline, Update, replay
from mnemotrap.sessioniser.sessioniser import Session


@dataclass(frozen=True)
class RunResult:
    attack: str
    source: str
    sessions: list[Session]
    """Sessions that came from this address. More than one means it was split."""
    alignment: Alignment
    """The steps of the run against the actions of those sessions."""
    first_score: Score | None
    last_score: Score | None

    @property
    def right(self) -> int:
        """Steps whose action in the session has the same target. Being there at the
        right time is not enough: attackers at the same pace fit each other's gaps."""
        return sum(step.target == action.target for step, action in self.alignment.pairs)

    @property
    def is_whole(self) -> bool:
        """The run became exactly one session, with nothing missing or foreign."""
        steps = len(self.alignment.pairs) + len(self.alignment.missed)
        return len(self.sessions) == 1 and self.right == steps and not self.alignment.extra


def compare(updates: list[Update], sessions: list[Session], steps: list[Step]) -> list[RunResult]:
    runs: dict[str, list[Step]] = defaultdict(list)
    for step in steps:
        runs[step.source or ""].append(step)
    results = []
    for source, run in runs.items():
        own = [session for session in sessions if session.origin == source]
        actions = [a for session in own for a in session.actions if a.verb is not Verb.WAIT]
        scores = [update.score for update in updates if update.session in own and update.score]
        results.append(
            RunResult(
                attack=run[0].attack,
                source=source,
                sessions=own,
                alignment=align(run, actions),
                first_score=scores[0] if scores else None,
                last_score=scores[-1] if scores else None,
            )
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.evaluation.sessions")
    parser.add_argument("archive", type=Path)
    parser.add_argument("steps", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    options = parser.parse_args()

    pipeline = Pipeline(Inventory.load(options.inventory))
    updates = replay(pipeline, options.archive)
    sessions = pipeline.sessioniser.sessions
    results = compare(updates, sessions, read_steps(options.steps))
    print(f"{'attack':12} {'source':12} sessions  steps right  foreign  first score  last score")
    for result in results:
        found = f"{result.right}/{len(result.alignment.pairs + result.alignment.missed)}"
        first, last = (
            f"{score.value:.3f}" if score else "-"
            for score in (result.first_score, result.last_score)
        )
        print(
            f"{result.attack:12} {result.source:12} {len(result.sessions):8} {found:>12} "
            f"{len(result.alignment.extra):8} {first:>12} {last:>11}"
        )
        if result.last_score:
            top = ", ".join(f"{name} {part:+.2f}" for name, part in result.last_score.top())
            print(f"{'':26}{top}")
    print(f"runs that are exactly one session: {sum(r.is_whole for r in results)}/{len(results)}")
    matched = {id(session) for result in results for session in result.sessions}
    print(f"sessions without a run: {sum(id(session) not in matched for session in sessions)}")


if __name__ == "__main__":
    main()
