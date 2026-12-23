"""Applies the mapping rules to raw events."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise
from urllib.parse import quote

from mnemotrap.actions import Action, Evidence, LoginOpened, Observation, SshArrival, SshDeparture
from mnemotrap.inventory import Inventory
from mnemotrap.mapper import decoy
from mnemotrap.mapper.audit import AuditEvent, Call
from mnemotrap.mapper.commands import CommandMapper
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.process import Process, ProcessTracker
from mnemotrap.mapper.reorder import ReorderBuffer
from mnemotrap.mapper.rules import ActionTemplate, Rule, load_command_rules, load_rule_files

PROCESS_RECORDS = frozenset(
    {"SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "SOCKADDR", "USER_CMD", "USER_AUTH"}
)

STALL = timedelta(seconds=15)
"""How long an agent may deliver nothing and still catch up. Until then a process
whose end was not seen may have ended. Seen once in the lab, for 15 seconds."""
REMEMBERED_DEPARTURES = 1000
SSH_CLIENT = '"/usr/bin/ssh"'
"""As the audit log writes it. scp, sftp and rsync start this program too."""


@dataclass
class Coverage:
    """What was decided so far.

    One decision is made per log line, or per process for everything auditd
    records about a process. `absorbed` counts the audit events behind the
    process decisions.
    """

    mapped: Counter[str] = field(default_factory=Counter)
    ignored: Counter[str] = field(default_factory=Counter)
    unmapped: Counter[str] = field(default_factory=Counter)
    examples: dict[str, Evidence] = field(default_factory=dict)
    """The latest raw event of each unmapped kind, to write a rule from."""
    absorbed: int = 0

    @property
    def rate(self) -> float:
        """Share of relevant decisions, those not ignored, that gave an action."""
        relevant = self.mapped.total() + self.unmapped.total()
        return self.mapped.total() / relevant if relevant else 0.0


class Mapper:
    def __init__(self, inventory: Inventory) -> None:
        self._inventory = inventory
        self._rules: dict[str, list[Rule]] = {}
        for file in load_rule_files():
            self._rules.setdefault(file.source, []).extend(file.rules)
        self._commands = CommandMapper(load_command_rules(), inventory)
        self._reorder = ReorderBuffer()
        self._departed: dict[tuple[str, datetime, int], None] = {}
        """Departures reported lately, by host, time and audit serial number. The
        number alone is not enough: it starts again when the host does."""
        self._processes = ProcessTracker(inventory)
        self.coverage = Coverage()

    def map(self, event: RawEvent) -> list[Observation]:
        """What can be decided now that this event has arrived.

        A command is decided when its process ends, so its action may come out
        with a later event. `Action.time` is always when it happened.
        """
        for rule in self._rules.get(event.source, []):
            if found := rule.match.search(event.message):
                fields = found.groupdict()
                peer_host = self._inventory.name_of(fields.get("peer") or "")
                if rule.origin == "lab_host" and peer_host is None:
                    continue
                return self._apply(rule, event, fields, peer_host)

        if event.source == decoy.SOURCE:
            found = decoy.read(event, self._inventory)
            if isinstance(found, Action):
                self.coverage.mapped[found.rule] += 1
            else:
                self.coverage.ignored["decoy-details"] += 1
            return [found] if found else []

        if event.source == "audit":
            audit = AuditEvent.parse(event.message)
            if login := audit.first("LOGIN"):
                self.coverage.ignored["audit-login-session"] += 1
                return [
                    LoginOpened(
                        time=event.time,
                        host=event.host,
                        process=int(login["pid"]),
                        login_session=login["ses"],
                    )
                ]
            if audit.records[0][0] in PROCESS_RECORDS:
                self.coverage.absorbed += 1
                found = self._departure(event, audit)
                return found + self._follow(self._reorder.push(event, audit))

        self._count_unmapped(event.kind, event.evidence)
        return []

    def tick(self, now: datetime) -> list[Observation]:
        """What is decided because time passed, when no new events arrive."""
        found = self._follow(self._reorder.tick(now))
        for host in self._inventory.hosts:
            found += self._decide(self._processes.expire(host, now - STALL))
        return found

    def flush(self) -> list[Observation]:
        """Decide the processes still running at the end of a recording."""
        actions = self._follow(self._reorder.flush())
        return actions + self._decide(self._processes.flush())

    def _count_unmapped(self, kind: str, evidence: Evidence) -> None:
        self.coverage.unmapped[kind] += 1
        self.coverage.examples[kind] = evidence

    def _follow(self, events: Iterable[tuple[RawEvent, AuditEvent]]) -> list[Observation]:
        found: list[Observation] = []
        for event, audit in events:
            found += self._departure(event, audit)
            complete = self._processes.add(event.host, event.time, audit, event.evidence)
            found += self._departure(event, audit, is_ordered=True)
            found += self._decide(complete)
        return found

    def _departure(
        self, event: RawEvent, audit: AuditEvent, is_ordered: bool = False
    ) -> list[Observation]:
        """Reported at once, without waiting for order or for the process.

        The login it leads to is about to appear on another host, and this one
        event has everything that is needed to connect the two. If it arrived
        in parts, it is reported as soon as they are joined.

        In its turn it is reported once more, with the account from the command
        line, which only the start of the process shows.
        """
        key = (event.host, event.time, audit.serial)
        if audit.call is not Call.CONNECT or not audit.peer:
            return []
        if key in self._departed and not is_ordered:
            return []
        fields = audit.first("SYSCALL") or {}
        address, port = audit.peer
        if fields.get("exe") != SSH_CLIENT or not port:
            return []
        account = None
        if is_ordered:
            process = self._processes.find(event.host, int(fields["pid"]))
            account = _ssh_account(process.arguments) if process else ""
        self._departed[key] = None
        if len(self._departed) > REMEMBERED_DEPARTURES:
            self._departed.pop(next(iter(self._departed)))
        return [
            SshDeparture(
                time=event.time,
                host=event.host,
                login_session=fields["ses"],
                destination=self._inventory.name_of(address) or address,
                account=account,
            )
        ]

    def _apply(
        self, rule: Rule, event: RawEvent, fields: dict[str, str | None], peer_host: str | None
    ) -> list[Observation]:
        if rule.action is None:
            self.coverage.ignored[rule.id] += 1
            if not (rule.arrival and event.process):
                return []
            origin = peer_host or fields["peer"] or ""
            return [
                SshArrival(time=event.time, host=event.host, process=event.process, origin=origin)
            ]
        self.coverage.mapped[rule.id] += 1
        action = Action(
            time=event.time,
            verb=rule.action.verb,
            target=_target(rule.action, event.host, fields),
            status=rule.action.status,
            host=event.host,
            origin=peer_host or fields.get("peer"),
            account=fields.get("account"),
            process=event.process,
            rule=rule.id,
            evidence=event.evidence,
        )
        return [action] * event.repeat

    def _decide(self, processes: Iterable[Process]) -> list[Observation]:
        actions: list[Observation] = []
        for process in processes:
            verdict = self._commands.map(process)
            if verdict.ignored:
                self.coverage.ignored[verdict.ignored] += 1
            elif not verdict.findings:
                self._count_unmapped(f"command:{process.program or 'unknown'}", process.evidence)
            for finding in verdict.findings:
                self.coverage.mapped[finding.rule] += 1
                actions.append(
                    Action(
                        time=finding.time,
                        verb=finding.verb,
                        target=finding.target,
                        status=finding.status,
                        host=process.host,
                        origin=process.host,
                        account=process.account,
                        login_session=process.session,
                        rule=finding.rule,
                        evidence=finding.evidence,
                    )
                )
        return actions


def _ssh_account(arguments: tuple[str, ...]) -> str:
    """The account in `ssh -l account host` or `ssh account@host`, if any."""
    for option, value in pairwise(arguments):
        if option == "-l":
            return value
    # Options may contain an @ as well, but only after a dash or an equals sign.
    names = (re.fullmatch(r"([^-=@/][^=@/]*)@[^@/]+", argument) for argument in arguments[1:])
    return next((name[1] for name in names if name), "")


def _target(template: ActionTemplate, host: str, fields: dict[str, str | None]) -> str:
    """Fill in the target. Values come from logs, so they are escaped."""
    values = {name: quote(value or "", safe="") for name, value in fields.items()}
    return template.target.format_map({**values, "host": host})
