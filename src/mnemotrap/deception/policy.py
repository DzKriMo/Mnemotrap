"""When to set a trap, and where Mnemotrap may do so without asking."""

from __future__ import annotations

from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from mnemotrap.actions import Action, Status
from mnemotrap.detector.model import Score
from mnemotrap.inventory import Inventory
from mnemotrap.sessioniser.sessioniser import Session


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    decoy: str
    """Host the bait leads to."""
    after_actions: int = Field(ge=1)
    """Actions before a session that arrives on another host gets bait there."""
    anywhere_after_actions: int = Field(ge=1)
    """Actions before a session gets bait where it is, if it never moved."""
    arrival_actions: int = Field(ge=1)
    """A session has just arrived for this many actions on a host. Later it has
    probably looked around already and would not find the bait."""
    minimum_score: float = Field(ge=0, le=1)
    """No bait below this score. Only applies once a session has a score."""
    automatic_hosts: frozenset[str]
    """Bait is planted here at once. Everywhere else an analyst has to agree."""
    lifetime_minutes: int = Field(ge=1)
    most_per_session: int = Field(ge=1)
    """An attacker may move on before finding the first bait. It gets another one
    on the next host, but no more once it has read one."""
    most_active: int = Field(ge=1)
    """Bait that may be in place at the same time."""

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.decoy in self.automatic_hosts:
            raise ValueError("bait on the decoy itself makes no sense")
        return self

    @classmethod
    def load(cls, path: Path, inventory: Inventory) -> Policy:
        policy = cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        if unknown := {policy.decoy, *policy.automatic_hosts} - inventory.hosts.keys():
            raise ValueError(f"hosts not in the inventory: {', '.join(sorted(unknown))}")
        return policy

    def wants_bait(self, session: Session, action: Action, score: Score | None) -> bool:
        """Whether this action is a moment to set a trap for the session."""
        # Only inside a login is it known whose folder the attacker looks at.
        is_inside = action.login_session or action.status is Status.OK
        if not (is_inside and action.account) or action.host == self.decoy:
            return False
        if score and score.value < self.minimum_score:
            return False
        count = len(session.actions)
        if count >= self.anywhere_after_actions:
            return True
        here = sum(item.host == action.host for item in session.actions)
        has_moved = here < count
        return has_moved and count >= self.after_actions and here <= self.arrival_actions
