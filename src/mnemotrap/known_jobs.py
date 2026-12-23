"""Jobs the owner of the network has listed, such as backups and scanners.

A job is known by all of these at once: the address it comes from, the hosts it
visits, the accounts it uses, and the kinds of action it needs. A session that
does anything else stops being a known job for good, because a list of harmless
sources is exactly what an attacker would like to hide behind.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from ipaddress import IPv4Network, ip_address
from itertools import combinations
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from mnemotrap.actions import Action, Verb
from mnemotrap.inventory import Inventory
from mnemotrap.sessioniser.sessioniser import Session


class Job(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sources: tuple[IPv4Network, ...] = Field(min_length=1)
    hosts: frozenset[str] = Field(min_length=1)
    accounts: frozenset[str] = frozenset()
    """Accounts it logs in with, or tries to. Empty if it never does."""
    verbs: frozenset[Verb] = Field(min_length=1)

    def comes_from(self, origin: str) -> bool:
        try:
            address = ip_address(origin)
        except ValueError:
            return False  # a monitored host, or an account seen without a login
        return any(address in network for network in self.sources)

    def includes(self, action: Action) -> bool:
        if action.verb is Verb.WAIT:
            return True
        if action.host not in self.hosts or action.verb not in self.verbs:
            return False
        if action.login_session:
            return action.account in self.accounts
        # From the outside a job always comes from its own address. From one
        # server to the next is somebody using the job's login to move on.
        is_direct = action.origin is not None and self.comes_from(action.origin)
        return is_direct and (action.account is None or action.account in self.accounts)


class KnownJobs(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    jobs: dict[str, Job] = {}

    @model_validator(mode="after")
    def _check(self) -> Self:
        for (name, job), (other_name, other) in combinations(self.jobs.items(), 2):
            if any(a.overlaps(b) for a in job.sources for b in other.sources):
                raise ValueError(f"{name} and {other_name} share an address, list them as one job")
        return self

    @classmethod
    def load(cls, path: Path, inventory: Inventory) -> KnownJobs:
        known = cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")) or {})
        for name, job in known.jobs.items():
            if unknown := job.hosts - inventory.hosts.keys():
                raise ValueError(f"{name}: not in the inventory: {', '.join(sorted(unknown))}")
            if any(job.comes_from(str(host.address)) for host in inventory.hosts.values()):
                raise ValueError(f"{name}: monitored hosts cannot be a source")
        return known

    def job_at(self, origin: str) -> str | None:
        return next((name for name, job in self.jobs.items() if job.comes_from(origin)), None)


@dataclass(frozen=True)
class Membership:
    """The job a session comes from, and whether it still behaves like it."""

    job: str
    left_at: int | None = None
    """Position of the first action that is not part of the job."""

    @property
    def is_known(self) -> bool:
        return self.left_at is None


class JobWatch:
    """Compares each session with its job, action by action."""

    def __init__(self, known: KnownJobs) -> None:
        self._known = known
        self._memberships: dict[str, Membership | None] = {}

    def add(self, session: Session, action: Action) -> Membership | None:
        """Take in the latest action of a session. None if it comes from no job."""
        if session.id not in self._memberships:
            name = self._known.job_at(session.origin)
            self._memberships[session.id] = Membership(name) if name else None
        membership = self._memberships[session.id]
        if (
            membership
            and membership.is_known
            and not self._known.jobs[membership.job].includes(action)
        ):
            membership = replace(membership, left_at=len(session.actions))
            self._memberships[session.id] = membership
        return membership
