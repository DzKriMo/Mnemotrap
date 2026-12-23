"""Turns finished processes into actions, using rules/commands.yaml."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from mnemotrap.actions import Evidence, Status, Verb
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.process import EACCES, EINPROGRESS, Connection, Process

UNSPECIFIED = ("0.0.0.0", "::")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PathArguments(_Strict):
    """How to find the paths on a command line."""

    skip: int = 0
    """Leading arguments that are not paths, such as the pattern of grep."""
    value_options: tuple[str, ...] = ()
    """Options followed by a separate value."""
    until_option: bool = False
    """Paths end at the first option, as in find."""

    def of(self, process: Process) -> list[str]:
        found: list[str] = []
        arguments = iter(process.arguments[1:])
        for argument in arguments:
            if argument.startswith("-") and argument != "-":
                if self.until_option and found:
                    break
                if argument in self.value_options:
                    next(arguments, None)
            elif self.until_option and argument in ("(", "!"):
                break
            else:
                found.append(argument)
        return [process.resolve(path) for path in found[self.skip :] if path != "-"]


class CommandRule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9-]+$")
    programs: frozenset[str]
    arguments: re.Pattern[str] | None = None
    ignore: str | None = None
    verb: Verb | None = None
    target: str | None = None
    paths: PathArguments | None = None
    """If set, one action per path argument, or for the working directory."""
    failure: Status = Status.ERROR
    """Status when the program reports failure and nothing explains it."""

    @model_validator(mode="after")
    def _check(self) -> Self:
        if (self.ignore is None) == (self.verb is None):
            raise ValueError(f"{self.id}: set exactly one of verb and ignore")
        if (self.verb is None) != (self.target is None):
            raise ValueError(f"{self.id}: verb and target go together")
        return self

    def fits(self, process: Process) -> bool:
        if process.program not in self.programs:
            return False
        return self.arguments is None or bool(
            self.arguments.search(" ".join(process.arguments[1:]))
        )


class KnownFiles(_Strict):
    verb: Verb
    target: str
    files: frozenset[str]


class Reader(PathArguments):
    programs: frozenset[str]


class ConnectionRules(_Strict):
    scan_ports: int = Field(ge=2)
    answered: dict[str, frozenset[int]]


class Elevation(_Strict):
    program: str
    target: str
    user_options: tuple[str, ...] = ()
    """Options that name the user. Without them it is the first plain argument."""
    value_options: tuple[str, ...] = ()
    """Other options followed by a separate value."""

    def user(self, process: Process) -> str:
        """The account asked for, root by default."""
        arguments = iter(process.arguments[1:])
        for argument in arguments:
            if not argument.startswith("-") or argument == "-":
                if self.user_options:
                    break  # the command, whose options are its own
                if argument != "-":
                    return argument
            if argument in self.value_options:
                next(arguments, None)
            for option in self.user_options:
                if argument == option:
                    return next(arguments, "root")
                if option.startswith("--") and argument.startswith(option + "="):
                    return argument.removeprefix(option + "=")
        return "root"


class CommandRules(_Strict):
    version: int
    session_setup: re.Pattern[str]
    elevations: tuple[Elevation, ...]
    connections: ConnectionRules
    known_files: tuple[KnownFiles, ...]
    commands: tuple[CommandRule, ...]
    readers: tuple[Reader, ...]


@dataclass(frozen=True)
class Finding:
    """One action seen in a process, before it is written as an Action."""

    rule: str
    time: datetime
    verb: Verb
    target: str
    status: Status
    evidence: Evidence


@dataclass(frozen=True)
class Verdict:
    findings: tuple[Finding, ...] = ()
    ignored: str | None = None
    """Rule that ignored the process. With no findings and no rule: unmapped."""


class CommandMapper:
    def __init__(self, rules: CommandRules, inventory: Inventory) -> None:
        self._rules = rules
        self._inventory = inventory

    def map(self, process: Process) -> Verdict:
        if self._is_session_setup(process):
            return Verdict(ignored="session-setup")
        for elevation in self._rules.elevations:
            if process.program == elevation.program:
                return self._elevation(process, elevation)
        rule = next((rule for rule in self._rules.commands if rule.fits(process)), None)
        findings = [*self._files_read(process)]
        if not self.is_ssh_client(process):
            findings += self._connections(process)
        if process.is_continued:
            return Verdict(tuple(findings), None if findings else "continued-process")

        if rule and rule.verb:
            findings += self._command(process, rule)
        elif reader := self._reader(process):
            findings += self._missing_or_known_files(process, reader, findings)
            if not findings and not reader.of(process):
                return Verdict(ignored="pipeline-filter")
        if not findings and rule:
            return Verdict(ignored=rule.id)
        return Verdict(tuple(sorted(findings, key=lambda finding: finding.time)))

    def is_ssh_client(self, process: Process) -> bool:
        return any(
            rule.id == "cmd-ssh-client" and rule.fits(process) for rule in self._rules.commands
        )

    def _is_session_setup(self, process: Process) -> bool:
        return any(
            self._rules.session_setup.search(" ".join(ancestor.arguments))
            or self._rules.session_setup.search(
                ancestor.arguments[-1] if ancestor.arguments else ""
            )
            for ancestor in process.ancestry
        )

    @staticmethod
    def _elevation(process: Process, elevation: Elevation) -> Verdict:
        if process.is_continued or (process.granted is not None and not process.is_verdict):
            return Verdict(ignored="elevation-already-reported")
        granted = process.granted if process.is_verdict else not process.exit_code
        finding = Finding(
            rule="elevation",
            time=process.started,
            verb=Verb.REQUEST_ACCESS,
            target=elevation.target.format(
                user=_escape(elevation.user(process)), host=process.host
            ),
            status=Status.OK if granted else Status.DENIED,
            evidence=process.evidence,
        )
        return Verdict((finding,))

    def _reader(self, process: Process) -> Reader | None:
        return next((r for r in self._rules.readers if process.program in r.programs), None)

    def _files_read(self, process: Process) -> Iterable[Finding]:
        """Sensitive files the process opened, each once with its best outcome."""
        outcome: dict[str, Finding] = {}
        for opened in process.opened:
            if opened.is_directory or not opened.is_read:
                continue
            if not self._inventory.is_sensitive(process.host, opened.path):
                continue
            status = _status_of(opened.error)
            if opened.path not in outcome or status is Status.OK:
                outcome[opened.path] = Finding(
                    rule="file-read",
                    time=opened.time,
                    verb=Verb.COLLECT,
                    target=_file(process.host, opened.path),
                    status=status,
                    evidence=opened.evidence,
                )
        return outcome.values()

    def _missing_or_known_files(
        self, process: Process, reader: Reader, read: list[Finding]
    ) -> Iterable[Finding]:
        already_read = {finding.target for finding in read}
        for path in reader.of(process):
            target = _file(process.host, path)
            if self._inventory.is_sensitive(process.host, path):
                # Every open of an existing sensitive file is recorded, so a
                # failed command without one means the file was not there.
                if process.exit_code and target not in already_read and not read:
                    yield Finding(
                        "file-missing",
                        process.started,
                        Verb.COLLECT,
                        target,
                        Status.NOT_FOUND,
                        process.evidence,
                    )
                continue
            for known in self._rules.known_files:
                if path in known.files:
                    yield Finding(
                        rule="known-file",
                        time=process.started,
                        verb=known.verb,
                        target=known.target.format(host=process.host),
                        status=self._path_status(process, path, Status.NOT_FOUND),
                        evidence=process.evidence,
                    )

    def _command(self, process: Process, rule: CommandRule) -> Iterable[Finding]:
        assert rule.verb and rule.target  # guaranteed by CommandRule._check
        if rule.paths is None:
            status = rule.failure if process.exit_code else Status.OK
            target = rule.target.format(host=process.host)
            yield Finding(rule.id, process.started, rule.verb, target, status, process.evidence)
            return
        for path in rule.paths.of(process) or [process.directory]:
            target = rule.target.format(host=process.host, path=_escape(path))
            status = self._path_status(process, path, rule.failure)
            yield Finding(rule.id, process.started, rule.verb, target, status, process.evidence)

    @staticmethod
    def _path_status(process: Process, path: str, failure: Status) -> Status:
        denied = {opened.path for opened in process.opened if opened.error == EACCES}
        if path in denied:
            return Status.DENIED
        # A tree walk that was refused some subdirectories still listed the rest.
        return failure if process.exit_code and not denied else Status.OK

    def _connections(self, process: Process) -> Iterable[Finding]:
        by_address: dict[str, dict[int, list[Connection]]] = {}
        for connection in process.connections:
            # Port 0 and the unspecified address are lookups by the resolver,
            # nothing is sent.
            if connection.port and connection.address not in UNSPECIFIED:
                ports = by_address.setdefault(connection.address, {})
                ports.setdefault(connection.port, []).append(connection)
        for address, ports in by_address.items():
            host = self._inventory.name_of(address) or address
            statuses = {
                port: self._connection_status(process, attempts) for port, attempts in ports.items()
            }
            first = min((attempts[0] for attempts in ports.values()), key=lambda c: c.time)
            if len(ports) >= self._rules.connections.scan_ports:
                answered = Status.OK in statuses.values()
                status = Status.OK if answered else Status.UNREACHABLE
                yield Finding(
                    "port-scan",
                    first.time,
                    Verb.ENUMERATE,
                    f"tcp://{host}",
                    status,
                    first.evidence,
                )
                continue
            for port, attempts in ports.items():
                yield Finding(
                    "connection",
                    attempts[0].time,
                    Verb.INSPECT,
                    f"tcp://{host}:{port}",
                    statuses[port],
                    attempts[0].evidence,
                )

    def _connection_status(self, process: Process, attempts: list[Connection]) -> Status:
        errors = {attempt.error for attempt in attempts}
        if 0 in errors:
            return Status.OK
        if EINPROGRESS not in errors:
            return Status.UNREACHABLE
        # A non-blocking connect returns before the answer. The exit code tells.
        answered = self._rules.connections.answered.get(process.program, frozenset())
        failed = process.exit_code and process.exit_code not in answered
        return Status.UNREACHABLE if failed else Status.OK


def _status_of(error: int) -> Status:
    if not error:
        return Status.OK
    return Status.DENIED if error == EACCES else Status.ERROR


def _escape(path: str) -> str:
    return re.sub(r"\s", "%20", path)


def _file(host: str, path: str) -> str:
    return f"file://{host}{_escape(path)}"
