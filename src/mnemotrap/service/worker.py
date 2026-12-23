"""Runs the pipeline on the live event stream.

The worker keeps its state in memory. After a restart it reads the stream from
the beginning and arrives at the same sessions with the same ids, so saving them
again changes nothing.
"""

from __future__ import annotations

import json
import logging
import re
import signal
from datetime import UTC, datetime, timedelta

from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from mnemotrap.deception.bait import Bait
from mnemotrap.deception.policy import Policy
from mnemotrap.inventory import Inventory
from mnemotrap.known_jobs import KnownJobs
from mnemotrap.mapper.archive import read_event
from mnemotrap.mapper.event import RawEvent
from mnemotrap.pipeline import Pipeline, Update
from mnemotrap.service.settings import CHANNEL, STREAM, Settings
from mnemotrap.service.store import Store

BATCH = 500
IDLE_MILLISECONDS = 250
FRESH = timedelta(seconds=30)
"""Bait is only set for an attacker who was active this recently."""
BAIT_REPORT = re.compile(r"^(planted|removed|failed) ([0-9a-f]{6})\b ?(.*)$")

log = logging.getLogger("mnemotrap.worker")


class Worker:
    def __init__(
        self,
        redis: Redis,
        store: Store,
        inventory: Inventory,
        policy: Policy | None = None,
        jobs: KnownJobs | None = None,
    ) -> None:
        """Without a policy the worker only watches."""
        self._redis = redis
        self._policy = policy
        self._store = store
        self._pipeline = Pipeline(inventory, jobs=jobs)
        self._position = "0"
        self._oldest: datetime | None = None
        """Time of the first event read."""
        self._is_pruned = False
        self.is_running = True

    def run(self) -> None:
        while self.is_running:
            self.step()

    def step(self) -> None:
        """Handle the next batch, or let time pass if there is none."""
        streams = self._redis.xread({STREAM: self._position}, BATCH, IDLE_MILLISECONDS)
        entries = streams[0][1] if streams else []
        updates: list[Update] = []
        for position, fields in entries:
            updates += self._handle(position, fields[b"event"])
            self._position = position
        if not entries:
            updates += self._pipeline.tick(datetime.now(UTC))
        if entries or updates:
            self._store.save(updates, self._pipeline.mapper.coverage)
        if not entries and self._oldest and not self._is_pruned:
            # The replay is over and saved. What it did not produce is outdated.
            known = [session.id for session in self._pipeline.sessioniser.sessions]
            self._store.prune(self._oldest, known)
            self._is_pruned = True
        if self._policy and self._is_pruned:
            self._set_traps(self._policy, updates)
        if updates:
            changed = sorted({update.session.id for update in updates})
            self._redis.publish(CHANNEL, json.dumps({"sessions": changed}))

    def _set_traps(self, policy: Policy, updates: list[Update]) -> None:
        """Decide about bait. Never during a replay, which only repeats the past."""
        for update in {update.session.id: update for update in updates}.values():
            session, action = update.session, update.action
            if datetime.now(UTC) - action.time > FRESH:
                continue
            if update.membership and update.membership.is_known:
                continue
            if not policy.wants_bait(session, action, update.session_score):
                continue
            traps = self._store.traps
            mode = traps.mode()
            if mode == "off":
                continue
            if traps.is_enough(session.id, action.host, policy.most_per_session):
                continue
            if traps.count_in_place() >= policy.most_active:
                log.warning("no bait for session %s, the limit is reached", session.id)
                continue
            assert action.account  # wants_bait has checked it
            bait = Bait.create(session.id, action.host, action.account, policy.decoy)
            is_automatic = action.host in policy.automatic_hosts
            traps.add(
                bait,
                "dry_run" if mode == "dry_run" else "approved" if is_automatic else "proposed",
            )

    def _take_report(self, event: RawEvent) -> None:
        """The script on a host says what became of a bait."""
        if report := BAIT_REPORT.match(event.message):
            result, bait_id, detail = report.groups()
            self._store.traps.report(bait_id, result, event.time, detail)

    def _handle(self, position: bytes, line: bytes) -> list[Update]:
        """One bad event must not stop the worker: it would fail on every restart."""
        try:
            record = json.loads(line)
            event = read_event(record)
            if event is None:
                return []
            if event.source == "mnemotrap-bait":
                self._take_report(event)
            self._oldest = self._oldest or event.time
            return list(self._pipeline.feed(event))
        except Exception:
            log.exception("skipped event %s", position.decode())
            self._pipeline.mapper.coverage.unmapped["invalid event"] += 1
            return []


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings.from_environment()
    store = Store(settings.database_url)
    store.open()
    redis = Redis.from_url(settings.redis_url)
    inventory = Inventory.load(settings.inventory)
    policy = Policy.load(settings.policy, inventory)
    jobs = KnownJobs.load(settings.known_jobs, inventory)
    worker = Worker(redis, store, inventory, policy, jobs)

    def stop(*_: object) -> None:
        worker.is_running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("reading %s", STREAM)
    try:
        worker.run()
    except RedisConnectionError:
        log.exception("lost Redis, exiting so that the restart replays the stream")
        raise SystemExit(1) from None
    finally:
        store.close()


if __name__ == "__main__":
    main()
