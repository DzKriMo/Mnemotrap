"""Restores the audit events of each host: whole and in order.

Wazuh changes both on the way. It analyses events in several threads, so the
archive is only roughly in order. And when processes run at the same time their
records interleave in the audit log, which makes the agent cut one event into
several. A process can only be followed from complete events in order.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from mnemotrap.actions import Evidence
from mnemotrap.mapper.audit import AuditEvent
from mnemotrap.mapper.event import RawEvent

HOLD = timedelta(seconds=1)
"""How long an event waits for its other parts and for earlier events, in the
host's own time. The largest lag in lab recordings is 0.45 seconds."""


@dataclass(order=True)
class _Entry:
    time: datetime
    serial: int
    raw: list[RawEvent] = field(compare=False)
    parts: list[AuditEvent] = field(compare=False)

    def whole(self) -> tuple[RawEvent, AuditEvent]:
        """The parts joined, with the system call record first."""
        records = [record for part in self.parts for record in part.records]
        records.sort(key=lambda record: record[0] != "SYSCALL")
        first = self.raw[0]
        line = "\n".join(raw.evidence.line for raw in self.raw)
        evidence = Evidence(fingerprint=first.evidence.fingerprint, line=line)
        return replace(first, evidence=evidence), AuditEvent(self.serial, tuple(records))


class ReorderBuffer:
    def __init__(self) -> None:
        self._waiting: dict[str, list[_Entry]] = {}
        self._entries: dict[tuple[str, int], _Entry] = {}
        self._newest: dict[str, datetime] = {}

    def push(self, raw: RawEvent, part: AuditEvent) -> Iterator[tuple[RawEvent, AuditEvent]]:
        """Add an event or a part of one, and yield those that waited long enough."""
        waiting = self._waiting.setdefault(raw.host, [])
        entry = self._entries.get((raw.host, part.serial))
        if entry and entry.time == raw.time:
            entry.raw.append(raw)
            entry.parts.append(part)
        else:
            entry = _Entry(raw.time, part.serial, [raw], [part])
            self._entries[raw.host, part.serial] = entry
            heapq.heappush(waiting, entry)
        self._newest[raw.host] = max(raw.time, self._newest.get(raw.host, raw.time))
        yield from self._release_until(raw.host, self._newest[raw.host] - HOLD)

    def tick(self, now: datetime) -> Iterator[tuple[RawEvent, AuditEvent]]:
        """Yield events that have waited long enough although nothing followed.

        Each host's own clock stays where its last event left it. If the host
        was not quiet but its agent stalled, the events that arrive afterwards
        are still sorted among themselves.
        """
        for host in self._waiting:
            yield from self._release_until(host, now - HOLD)

    def flush(self) -> Iterator[tuple[RawEvent, AuditEvent]]:
        for host, waiting in self._waiting.items():
            while waiting:
                yield self._release(host)

    def _release_until(self, host: str, limit: datetime) -> Iterator[tuple[RawEvent, AuditEvent]]:
        waiting = self._waiting[host]
        while waiting and waiting[0].time <= limit:
            yield self._release(host)

    def _release(self, host: str) -> tuple[RawEvent, AuditEvent]:
        entry = heapq.heappop(self._waiting[host])
        self._entries.pop((host, entry.serial), None)
        return entry.whole()
