"""The monitoring pipeline: raw event, action, session, score.

    python -m mnemotrap.pipeline ARCHIVE --inventory lab/inventory.yaml

replays a recorded Wazuh archive and prints the sessions ranked by score.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from mnemotrap.actions import Action, Observation
from mnemotrap.detector.model import Score
from mnemotrap.detector.scorer import SessionScorer
from mnemotrap.inventory import Inventory
from mnemotrap.known_jobs import JobWatch, KnownJobs, Membership
from mnemotrap.mapper.archive import read_archive
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.mapper import Mapper
from mnemotrap.sessioniser.sessioniser import Session, Sessioniser, Settings

DELIVERY = timedelta(seconds=2)
"""Time within which Wazuh delivers an event. Without new events, everything
older than this is assumed to have arrived."""

TICK = timedelta(milliseconds=250)
REMEMBERED = 100_000
"""Events kept in mind to recognise repeated deliveries."""


@dataclass(frozen=True)
class Update:
    session: Session
    action: Action
    sequence: int
    """Position of the action in its session, from 1."""
    score: Score | None
    """Score after this action, None if there is none for it."""
    session_score: Score | None
    """Latest score of the session."""
    decided: datetime | None
    """Receipt time of the event that completed the decision, None at the end
    of a recording."""
    membership: Membership | None = None
    """The listed job the session comes from, if any."""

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
        jobs: KnownJobs | None = None,
    ) -> None:
        self.mapper = Mapper(inventory)
        self.sessioniser = Sessioniser(frozenset(inventory.hosts), settings)
        self._scorer = scorer or SessionScorer()
        self._jobs = JobWatch(jobs or KnownJobs())
        self._ticked: datetime | None = None
        self._seen: OrderedDict[str, None] = OrderedDict()

    def feed(self, event: RawEvent) -> Iterator[Update]:
        if self._is_duplicate(event):
            return
        yield from self._advance(self.mapper.map(event), event.received)
        # Events from one host move time forward on all of them. Otherwise the
        # last command on a quiet host would wait for the next one there.
        if self._ticked is None or event.received - self._ticked >= TICK:
            yield from self.tick(event.received)

    def _is_duplicate(self, event: RawEvent) -> bool:
        """The transport delivers at least once, so an event may come twice."""
        fingerprint = event.evidence.fingerprint
        if fingerprint in self._seen:
            return True
        self._seen[fingerprint] = None
        if len(self._seen) > REMEMBERED:
            self._seen.popitem(last=False)
        return False

    def tick(self, now: datetime) -> Iterator[Update]:
        """Decide what only waits for time to pass."""
        self._ticked = now
        settled = now - DELIVERY
        yield from self._advance(self.mapper.tick(settled), now)
        for session, action in self.sessioniser.tick(settled):
            yield self._score(session, action, now)

    def finish(self) -> Iterator[Update]:
        yield from self._advance(self.mapper.flush(), None)
        for session, action in self.sessioniser.flush():
            yield self._score(session, action, None)

    def _advance(self, found: Iterable[Observation], decided: datetime | None) -> Iterator[Update]:
        for item in found:
            for session, action in self.sessioniser.add(item):
                yield self._score(session, action, decided)

    def _score(self, session: Session, action: Action, decided: datetime | None) -> Update:
        score = self._scorer.add(session.id, action)
        latest = self._scorer.latest.get(session.id)
        membership = self._jobs.add(session, action)
        return Update(session, action, len(session.actions), score, latest, decided, membership)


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
