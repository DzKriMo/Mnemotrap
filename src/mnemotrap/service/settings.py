"""Settings, read from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

STREAM = "mnemotrap:events"
"""Raw Wazuh events, one JSON document per entry."""
CHANNEL = "mnemotrap:updates"
"""Announces which sessions changed."""


@dataclass(frozen=True)
class Settings:
    redis_url: str
    database_url: str
    inventory: Path
    dashboard: Path | None
    """Folder with the built dashboard, if the API should serve it."""
    allowed_hosts: tuple[str, ...]
    """Host names the API answers to."""
    policy: Path = Path("deploy/policy.yaml")
    known_jobs: Path = Path("deploy/known-jobs.yaml")
    wazuh_url: str = "https://10.77.0.5:55000"
    wazuh_account: Path = Path("lab/manager/api")
    """Folder with the account and the certificate for the Wazuh API."""
    dashboard_url: str = "http://localhost:8420"
    """Where analysts open the dashboard, for links in alarms."""

    @classmethod
    def from_environment(cls) -> Settings:
        dashboard = os.environ.get("MNEMOTRAP_DASHBOARD")
        return cls(
            redis_url=os.environ.get("MNEMOTRAP_REDIS_URL", "redis://localhost:6379/0"),
            database_url=os.environ.get(
                "MNEMOTRAP_DATABASE_URL", "postgresql://localhost/mnemotrap"
            ),
            inventory=Path(os.environ.get("MNEMOTRAP_INVENTORY", "lab/inventory.yaml")),
            dashboard=Path(dashboard) if dashboard else None,
            allowed_hosts=tuple(
                os.environ.get("MNEMOTRAP_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
            ),
            policy=Path(os.environ.get("MNEMOTRAP_POLICY", cls.policy)),
            known_jobs=Path(os.environ.get("MNEMOTRAP_KNOWN_JOBS", cls.known_jobs)),
            wazuh_url=os.environ.get("MNEMOTRAP_WAZUH_URL", cls.wazuh_url),
            wazuh_account=Path(os.environ.get("MNEMOTRAP_WAZUH_ACCOUNT", cls.wazuh_account)),
            dashboard_url=os.environ.get("MNEMOTRAP_DASHBOARD_URL", cls.dashboard_url),
        )
