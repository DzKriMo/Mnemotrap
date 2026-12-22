"""The monitoring pipeline: raw event, action, session, score.

    python -m mnemotrap.pipeline ARCHIVE --inventory lab/inventory.yaml

replays a recorded Wazuh archive and prints the sessions ranked by score.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from mnemotrap.actions import Action, Observation
from mnemotrap.detector.model import Score
from mnemotrap.detector.scorer import SessionScorer
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import read_archive
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.mapper import Mapper
from mnemotrap.sessioniser.sessioniser import Session, Sessioniser, Settings


@dataclass(frozen=True)
class Update:
    session: Session
    action: Action
    score: Score | None
    decided: datetime | None
    """Receipt time of the event that completed the decision, None at the end
    of a recording."""

    @property
    def delay(self) -> timedelta | None:
        """Time from the action to its score, without the pipeline's own work."""
        return self.decided - self.action.time if self.decided else None


class Pipeline:
    def __init__(
        self,
        inventory: Inventory,
        settings: Settings | None = None,
        scorer: SessionScorer | None = None,
    ) -> None:
        self.mapper = Mapper(inventory)
        self.sessioniser = Sessioniser(frozenset(inventory.hosts), settings)
        self._scorer = scorer or SessionScorer()

    def feed(self, event: RawEvent) -> Iterator[Update]:
        yield from self._advance(self.mapper.map(event), event.received)

    def finish(self) -> Iterator[Update]:
        yield from self._advance(self.mapper.flush(), None)
        for session, action in self.sessioniser.flush():
            yield self._score(session, action, None)

    def _advance(self, found: Iterable[Observation], decided: datetime | None) -> Iterator[Update]:
        for item in found:
            for session, action in self.sessioniser.add(item):
                yield self._score(session, action, decided)

    def _score(self, session: Session, action: Action, decided: datetime | None) -> Update:
        return Update(session, action, self._scorer.add(session.id, action), decided)


def replay(pipeline: Pipeline, archive: Path) -> list[Update]:
    updates = [update for event in read_archive(archive) for update in pipeline.feed(event)]
    return updates + list(pipeline.finish())


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.pipeline")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    options = parser.parse_args()

    pipeline = Pipeline(Inventory.load(options.inventory))
    updates = replay(pipeline, options.archive)
    latest = {update.session.id: update.score for update in updates if update.score}
    sessions = sorted(
        pipeline.sessioniser.sessions,
        key=lambda session: latest[session.id].value if session.id in latest else -1,
        reverse=True,
    )
    print(f"{'score':>6} {'actions':>7}  {'session':24} {'origin':16} hosts and main features")
    for session in sessions:
        score = latest.get(session.id)
        value = f"{score.value:.3f}" if score else "-"
        top = ", ".join(f"{name} {part:+.2f}" for name, part in score.top()) if score else ""
        hosts = " > ".join(session.hosts)
        print(f"{value:>6} {len(session.actions):7}  {session.id:24} {session.origin:16} {hosts}")
        if top:
            print(f"{'':16}{top}")
    delays = sorted(update.delay.total_seconds() for update in updates if update.delay)
    if delays:
        median, worst = delays[len(delays) // 2], delays[int(len(delays) * 0.95)]
        print(f"delay from action to score: median {median:.1f} s, 95th percentile {worst:.1f} s")


if __name__ == "__main__":
    main()
