"""Known hosts, used to name targets and to recognise movement between hosts."""

from __future__ import annotations

from ipaddress import IPv4Address
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict


class Host(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    address: IPv4Address
    sensitive: tuple[str, ...] = ()
    """Paths whose files are protected. auditd must watch the same paths."""

    def is_sensitive(self, path: str) -> bool:
        return any(path == root or path.startswith(root + "/") for root in self.sensitive)


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    hosts: dict[str, Host]

    @classmethod
    def load(cls, path: Path) -> Inventory:
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))

    def name_of(self, address: str) -> str | None:
        """Host name for an address, or None if the address is not a known host."""
        return next(
            (name for name, host in self.hosts.items() if str(host.address) == address), None
        )

    def is_sensitive(self, host: str, path: str) -> bool:
        return host in self.hosts and self.hosts[host].is_sensitive(path)
