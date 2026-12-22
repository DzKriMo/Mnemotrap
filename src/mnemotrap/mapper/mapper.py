"""Applies the mapping rules to raw events."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import quote

from mnemotrap.actions import Action
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.rules import ActionTemplate, Rule, RuleFile, load_rule_files


@dataclass
class Coverage:
    """What happened to the events seen so far."""

    mapped: Counter[str] = field(default_factory=Counter)
    ignored: Counter[str] = field(default_factory=Counter)
    unmapped: Counter[str] = field(default_factory=Counter)

    @property
    def total(self) -> int:
        return self.mapped.total() + self.ignored.total() + self.unmapped.total()


class Mapper:
    def __init__(self, inventory: Inventory, files: list[RuleFile] | None = None) -> None:
        self._inventory = inventory
        self._rules: dict[str, list[Rule]] = {}
        for file in files if files is not None else load_rule_files():
            self._rules.setdefault(file.source, []).extend(file.rules)
        self.coverage = Coverage()

    def map(self, event: RawEvent) -> list[Action]:
        """Actions for one event. Empty if it was ignored or has no rule."""
        for rule in self._rules.get(event.source, []):
            found = rule.match.search(event.message)
            if not found:
                continue
            fields = found.groupdict()
            peer_host = self._inventory.name_of(fields.get("peer") or "")
            if rule.origin == "lab_host" and peer_host is None:
                continue
            if rule.action is None:
                self.coverage.ignored[rule.id] += 1
                return []
            self.coverage.mapped[rule.id] += 1
            action = Action(
                time=event.time,
                verb=rule.action.verb,
                target=_target(rule.action, event.host, fields),
                status=rule.action.status,
                host=event.host,
                origin=peer_host or fields.get("peer"),
                account=fields.get("account"),
                rule=rule.id,
                evidence=event.fingerprint,
            )
            return [action] * event.repeat
        self.coverage.unmapped[event.kind] += 1
        return []


def _target(template: ActionTemplate, host: str, fields: dict[str, str | None]) -> str:
    """Fill in the target. Values come from logs, so they are escaped."""
    values = {name: quote(value or "", safe="") for name, value in fields.items()}
    return template.target.format_map({**values, "host": host})
