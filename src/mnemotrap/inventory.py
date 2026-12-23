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
    """Paths whose files are protected. auditd must watch the same paths. A star
    stands for one folder name."""

    def is_sensitive(self, path: str) -> bool:
        return any(_is_below(root, path) for root in self.sensitive)

    def watched_place(self, name: str, owner: str) -> str | None:
        """The sensitive path that ends in this name. A star is taken as the owner,
        because it stands for home folders."""
        places = {root.replace("*", owner) for root in self.sensitive if owner or "*" not in root}
        found = [place for place in places if place.endswith(f"/{name}")]
        return found[0] if len(found) == 1 else None


def _is_below(root: str, path: str) -> bool:
    wanted, found = root.split("/"), path.split("/")
    return len(found) >= len(wanted) and all(
        name in ("*", part) for name, part in zip(wanted, found, strict=False)
    )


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

    def watched_place(self, host: str, name: str, owner: str) -> str | None:
        return self.hosts[host].watched_place(name, owner) if host in self.hosts else None
