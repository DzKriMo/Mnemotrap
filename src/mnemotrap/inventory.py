"""Known hosts, used to name targets and to recognise movement between hosts."""

from __future__ import annotations

from ipaddress import IPv4Address
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    hosts: dict[str, IPv4Address]

    @classmethod
    def load(cls, path: Path) -> Inventory:
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))

    def name_of(self, address: str) -> str | None:
        """Host name for an address, or None if the address is not a known host."""
        return next((name for name, ip in self.hosts.items() if str(ip) == address), None)
