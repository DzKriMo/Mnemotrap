"""Runs the pipeline on the live event stream.

The worker keeps its state in memory. After a restart it reads the stream from
the beginning and arrives at the same sessions with the same ids, so saving them
again changes nothing.
"""

from __future__ import annotations

import json
import logging
import signal
from datetime import UTC, datetime

from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import MANAGER_ID
from mnemotrap.mapper.event import RawEvent
from mnemotrap.pipeline import Pipeline, Update
from mnemotrap.service.settings import CHANNEL, STREAM, Settings
from mnemotrap.service.store import Store

BATCH = 500
IDLE_MILLISECONDS = 250

log = logging.getLogger("mnemotrap.worker")


class Worker:
    def __init__(self, redis: Redis, store: Store, inventory: Inventory) -> None:
        self._redis = redis
        self._store = store
        self._pipeline = Pipeline(inventory)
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
        if updates:
            changed = sorted({update.session.id for update in updates})
            self._redis.publish(CHANNEL, json.dumps({"sessions": changed}))

    def _handle(self, position: bytes, line: bytes) -> list[Update]:
        """One bad event must not stop the worker: it would fail on every restart."""
        try:
            record = json.loads(line)
            if record["agent"]["id"] == MANAGER_ID:
                return []
            event = RawEvent.from_wazuh(record)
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
    worker = Worker(redis, store, Inventory.load(settings.inventory))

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
