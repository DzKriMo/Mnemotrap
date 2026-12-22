"""Restores the audit events of each host: whole and in order.

Wazuh changes both on the way. It analyses events in several threads, so the
archive is only roughly in order. And when processes run at the same time their
records interleave in the audit log, which makes the agent cut one event into
several. A process can only be followed from complete events in order.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from mnemotrap.mapper.audit import AuditEvent
from mnemotrap.mapper.event import RawEvent

HOLD = timedelta(seconds=1)
"""How long an event waits for its other parts and for earlier events, in the
host's own time. The largest lag in lab recordings is 0.45 seconds."""


@dataclass(order=True)
class _Entry:
    time: datetime
    serial: int
    raw: RawEvent = field(compare=False)
    parts: list[AuditEvent] = field(compare=False)

    def whole(self) -> AuditEvent:
        """The parts joined, with the system call record first."""
        records = [record for part in self.parts for record in part.records]
        records.sort(key=lambda record: record[0] != "SYSCALL")
        return AuditEvent(self.serial, tuple(records))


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
            entry.parts.append(part)
        else:
            entry = _Entry(raw.time, part.serial, raw, [part])
            self._entries[raw.host, part.serial] = entry
            heapq.heappush(waiting, entry)
        newest = max(raw.time, self._newest.get(raw.host, raw.time))
        self._newest[raw.host] = newest
        while waiting and newest - waiting[0].time >= HOLD:
            yield self._release(raw.host)

    def flush(self) -> Iterator[tuple[RawEvent, AuditEvent]]:
        for host, waiting in self._waiting.items():
            while waiting:
                yield self._release(host)

    def _release(self, host: str) -> tuple[RawEvent, AuditEvent]:
        entry = heapq.heappop(self._waiting[host])
        self._entries.pop((host, entry.serial), None)
        return entry.raw, entry.whole()
