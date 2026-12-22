"""Puts the audit events of each host back in order.

Wazuh analyses events in several threads, so the archive is only roughly in
order. In lab recordings about one audit event in twenty arrives late, by up to
half a second. A process cannot be followed if its files come before its start.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from mnemotrap.mapper.audit import AuditEvent
from mnemotrap.mapper.event import RawEvent

HOLD = timedelta(seconds=1)
"""How long an event waits for earlier ones, in the host's own time."""


@dataclass(order=True)
class _Entry:
    time: datetime
    serial: int
    arrival: int
    raw: RawEvent = field(compare=False)
    audit: AuditEvent = field(compare=False)


class ReorderBuffer:
    def __init__(self) -> None:
        self._waiting: dict[str, list[_Entry]] = {}
        self._newest: dict[str, datetime] = {}
        self._arrivals = 0

    def push(self, raw: RawEvent, audit: AuditEvent) -> Iterator[tuple[RawEvent, AuditEvent]]:
        """Add an event and yield those that have waited long enough."""
        waiting = self._waiting.setdefault(raw.host, [])
        self._arrivals += 1
        heapq.heappush(waiting, _Entry(raw.time, audit.serial, self._arrivals, raw, audit))
        newest = max(raw.time, self._newest.get(raw.host, raw.time))
        self._newest[raw.host] = newest
        while waiting and newest - waiting[0].time >= HOLD:
            entry = heapq.heappop(waiting)
            yield entry.raw, entry.audit

    def flush(self) -> Iterator[tuple[RawEvent, AuditEvent]]:
        for waiting in self._waiting.values():
            while waiting:
                entry = heapq.heappop(waiting)
                yield entry.raw, entry.audit
