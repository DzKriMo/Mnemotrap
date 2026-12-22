"""Line rules, loaded from YAML and checked at start-up.

A rule file covers one log source that writes self-contained lines. Commands
need several events and have their own rules, in commands.yaml.

Within a file, the first rule that matches decides. It either produces an
action or ignores the event for a stated reason. An event no rule matches is
counted as unmapped, never guessed.
"""

from __future__ import annotations

import re
from importlib import resources
from string import Formatter
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from mnemotrap.actions import Status, Verb
from mnemotrap.mapper.commands import CommandRules

BUILTIN_FIELDS = {"host"}
COMMANDS = "commands.yaml"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ActionTemplate(_Strict):
    verb: Verb
    target: str
    status: Status


class Rule(_Strict):
    id: str = Field(pattern=r"^[a-z0-9-]+$")
    match: re.Pattern[str]
    origin: Literal["any", "lab_host"] = "any"
    """`lab_host` limits the rule to events whose `peer` is a known host."""
    action: ActionTemplate | None = None
    ignore: str | None = None
    arrival: bool = False
    """The line reports an incoming connection from `peer`. Used with ignore."""

    @model_validator(mode="after")
    def _check(self) -> Self:
        if (self.action is None) == (self.ignore is None):
            raise ValueError(f"{self.id}: set exactly one of action and ignore")
        groups = set(self.match.groupindex)
        if (self.origin != "any" or self.arrival) and "peer" not in groups:
            raise ValueError(f"{self.id}: origin and arrival need a 'peer' group")
        if self.action:
            used = {name for _, name, _, _ in Formatter().parse(self.action.target) if name}
            if missing := used - groups - BUILTIN_FIELDS:
                raise ValueError(f"{self.id}: target uses unknown fields {sorted(missing)}")
        return self


class RuleFile(_Strict):
    version: int
    source: str
    rules: list[Rule]


def load_rule_files() -> list[RuleFile]:
    folder = resources.files("mnemotrap.mapper") / "rules"
    names = sorted(entry.name for entry in folder.iterdir() if entry.name.endswith(".yaml"))
    files = [RuleFile.model_validate(_read(name)) for name in names if name != COMMANDS]
    ids = [rule.id for file in files for rule in file.rules]
    if duplicates := {rule_id for rule_id in ids if ids.count(rule_id) > 1}:
        raise ValueError(f"duplicate rule ids: {sorted(duplicates)}")
    return files


def load_command_rules() -> CommandRules:
    return CommandRules.model_validate(_read(COMMANDS))


def _read(name: str) -> object:
    path = resources.files("mnemotrap.mapper") / "rules" / name
    return yaml.safe_load(path.read_text(encoding="utf-8"))
