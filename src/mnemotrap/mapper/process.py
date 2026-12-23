"""Follows processes from start to exit.

One audit event rarely says what a command achieved. The start record holds the
command line, later records hold files and connections, and only the exit code
tells whether it worked. The tracker collects them and releases each process
once it has ended.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from itertools import takewhile

from mnemotrap.actions import Evidence
from mnemotrap.deception.bait import NOTE
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.audit import AT_FDCWD, WRITE_ONLY, X86_64, AuditEvent, Call

EACCES = 13
EINPROGRESS = 115
SETTLE = timedelta(seconds=10)
"""A process still running after this long is released without an exit code."""
KEEP_EXITED = timedelta(minutes=10)
KEEP_RUNNING = timedelta(days=1)
CLEANING = timedelta(minutes=1)
RESTART = timedelta(seconds=5)
"""Events this far apart never have their serial numbers the wrong way round,
unless the host was restarted in between."""


@dataclass(frozen=True)
class Opened:
    time: datetime
    path: str
    is_directory: bool
    is_read: bool
    error: int
    """Zero if the open succeeded, otherwise the error number."""
    evidence: Evidence


@dataclass(frozen=True)
class Connection:
    time: datetime
    address: str
    port: int
    error: int
    evidence: Evidence


@dataclass
class Process:
    host: str
    pid: int
    parent: Process | None
    started: datetime
    evidence: Evidence
    session: str
    account: str
    directory: str = "/"
    arguments: tuple[str, ...] = ()
    opened: list[Opened] = field(default_factory=list)
    descriptors: dict[int, str] = field(default_factory=dict)
    """Directories this process has opened, by the number it got for them."""
    connections: list[Connection] = field(default_factory=list)
    exit_code: int | None = None
    granted: bool | None = None
    """For sudo and su: whether the request was allowed."""
    is_verdict: bool = False
    """Set on the copy that reports `granted`."""
    released: bool = False
    is_continued: bool = False
    """Set on later activity of a process that was already released."""

    @property
    def program(self) -> str:
        return posixpath.basename(self.arguments[0]).lstrip("-") if self.arguments else ""

    def resolve(self, path: str) -> str:
        return posixpath.normpath(posixpath.join(self.directory, path))

    @property
    def ancestry(self) -> Iterator[Process]:
        process: Process | None = self
        while process:
            yield process
            process = process.parent


class ProcessTracker:
    def __init__(self, inventory: Inventory) -> None:
        self._inventory = inventory
        self._processes: dict[tuple[str, int], Process] = {}
        self._running: dict[str, dict[int, Process]] = {}
        """Processes not released yet, by host, in the order of their start."""
        self._cleaned: datetime | None = None
        self._newest: dict[str, tuple[datetime, int]] = {}
        """Time and serial number of the latest event of each host."""

    def add(
        self, host: str, time: datetime, event: AuditEvent, evidence: Evidence
    ) -> list[Process]:
        """Take in one event and return the processes that are now complete."""
        complete = self._notice_restart(host, time, event.serial)
        complete += self.expire(host, time)
        if event.granted:
            pid, granted = event.granted
            process = self._processes.get((host, pid))
            if process and process.granted is None:
                # Known now, although su or sudo may run on for hours.
                process.granted = granted
                complete.append(replace(process, evidence=evidence, is_verdict=True))
            return complete
        if event.call is None:
            return complete

        fields = event.first("SYSCALL") or {}
        pid = int(fields["pid"])
        process = self._processes.get((host, pid))
        if process and process.exit_code is not None:
            process = None  # the number was reused

        if event.call is Call.EXEC:
            self._execute(host, pid, time, event, fields, evidence, process)
        elif process is None:
            pass  # a fork that never ran a program of its own
        elif event.call is Call.EXIT:
            process.exit_code = int(fields["a0"], 16) & 0xFF
            if not process.released:
                self._release(process)
                complete.append(process)
        elif event.call is Call.CONNECT and event.peer:
            connection = Connection(time, *event.peer, _error(fields), evidence)
            process.connections.append(connection)
            if process.released:
                complete.append(_continue(process, evidence, connections=[connection]))
        elif event.call is Call.OPEN and event.path:
            opened = self._opened(process, time, event, fields, evidence)
            process.opened.append(opened)
            if process.released:
                complete.append(_continue(process, evidence, opened=[opened]))
        return complete

    def _notice_restart(self, host: str, time: datetime, serial: int) -> list[Process]:
        """Forget the processes of a host that was restarted, and return those that
        were still running. Their numbers are given out again, and a new command
        would be taken for part of an old one."""
        newest, highest = self._newest.get(host, (time, serial))
        if time >= newest:
            self._newest[host] = (time, serial)
        if serial >= highest or time - newest <= RESTART:
            return []
        ended = list(self._running.pop(host, {}).values())
        for process in ended:
            process.released = True
        for key in [key for key in self._processes if key[0] == host]:
            del self._processes[key]
        return ended

    def find(self, host: str, pid: int) -> Process | None:
        return self._processes.get((host, pid))

    def flush(self) -> list[Process]:
        """Release everything still running, at the end of a recording."""
        running = [process for process in self._processes.values() if not process.released]
        for process in running:
            self._release(process)
        return running

    def _execute(
        self,
        host: str,
        pid: int,
        time: datetime,
        event: AuditEvent,
        fields: dict[str, str],
        evidence: Evidence,
        process: Process | None,
    ) -> None:
        if process is None or process.released:
            process = Process(
                host=host,
                pid=pid,
                parent=self._processes.get((host, int(fields["ppid"]))),
                started=time,
                evidence=evidence,
                session=fields["ses"],
                account=fields.get("AUID", fields["auid"]).strip('"'),
            )
            self._processes[host, pid] = process
        # Running another program in the same process replaces the first one,
        # as in "bash -c id". What counts is the last program.
        running = self._running.setdefault(host, {})
        running.pop(pid, None)
        running[pid] = process
        process.started = time
        process.evidence = evidence
        process.arguments = event.arguments or ()
        process.directory = event.directory or process.directory

    def _opened(
        self,
        process: Process,
        time: datetime,
        event: AuditEvent,
        fields: dict[str, str],
        evidence: Evidence,
    ) -> Opened:
        path, is_directory = event.path or ("", False)
        is_openat = fields["arch"] == X86_64 and fields["syscall"] == "257"
        flags = int(fields["a2" if is_openat else "a1"], 16)
        error = _error(fields)
        if path.startswith("/"):
            pass
        elif is_openat and fields["a0"] != AT_FDCWD:
            path = self._below_descriptor(process, int(fields["a0"], 16), path, event.owner)
        else:
            path = posixpath.join(event.directory or process.directory, path)
        path = posixpath.normpath(path)
        if is_directory and not error:
            process.descriptors[int(fields.get("exit", "-1"))] = path
        return Opened(
            time=time,
            path=path,
            is_directory=is_directory,
            is_read=flags & 0o3 != WRITE_ONLY,
            error=error,
            evidence=evidence,
        )

    def _below_descriptor(self, process: Process, number: int, path: str, owner: str) -> str:
        """Resolve a path given relative to an open directory.

        The record holds the number of that directory, not its name. Only
        directories in watched places are recorded. So if this one was not, the
        path itself can be where a watched place begins, or a note, which is
        watched on its own.
        """
        if number in process.descriptors:
            return posixpath.join(process.descriptors[number], path)
        if place := self._inventory.watched_place(process.host, path, owner):
            return place
        if NOTE.fullmatch(path) and owner:
            return f"/home/{owner}/notes/{path}"
        # Tools may copy the number. They open a directory right before its
        # entries, so it is the last one.
        for opened in reversed(process.opened):
            if opened.is_directory and not opened.error:
                return posixpath.join(opened.path, path)
        return posixpath.join(process.directory, path)

    def expire(self, host: str, now: datetime) -> list[Process]:
        """Release processes of a host that have been running for long."""
        self._forget(now)
        running = self._running.setdefault(host, {})
        # In order of their start, so the first recent one ends the search.
        expired = list(takewhile(lambda p: now - p.started > SETTLE, running.values()))
        for process in expired:
            self._release(process)
        return expired

    def _release(self, process: Process) -> None:
        process.released = True
        self._running.get(process.host, {}).pop(process.pid, None)

    def _forget(self, now: datetime) -> None:
        """Drop old processes now and then, so that memory does not grow."""
        if self._cleaned and now - self._cleaned < CLEANING:
            return
        self._cleaned = now
        for key, process in list(self._processes.items()):
            keep = KEEP_RUNNING if process.exit_code is None else KEEP_EXITED
            if process.released and now - process.started > keep:
                del self._processes[key]


def _continue(
    process: Process,
    evidence: Evidence,
    opened: list[Opened] | None = None,
    connections: list[Connection] | None = None,
) -> Process:
    """One new open or connection of a long-running process, such as a shell."""
    return replace(
        process,
        evidence=evidence,
        opened=opened or [],
        connections=connections or [],
        is_continued=True,
    )


def _error(fields: dict[str, str]) -> int:
    return max(0, -int(fields.get("exit", "0")))
