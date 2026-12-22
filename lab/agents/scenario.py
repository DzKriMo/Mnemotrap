"""The paper's scenarios, laid out on the lab hosts.

The paper's generator draws a network of hosts, services, credential stores and
datasets from a seed. Each run gets its own copy on the real hosts:

    /srv/range/RUN/assets/   one file per dataset and store
    /srv/range/RUN/peers/    one entry per neighbouring host
    /srv/www/RUN/            the catalogue behind the web server

A credential is the password of an account. A protected asset can only be read
by its account, so access control is done by the hosts, not by this code.
Hidden assets are dot files, which a plain listing does not show.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from adr.simulator.engine import Engine
from adr.simulator.generator import generate
from adr.simulator.graph import Node
from adr.simulator.scenarios import ScenarioSpec

HOSTS = ("jump-01", "web-01", "app-01", "file-01", "mail-01", "db-01")
"""Lab hosts in the order of the generator: host-00 is the way in."""

# Six hosts is the smallest network the generator can draw. The simulator's
# random errors are switched off: on real hosts, errors come from the hosts.
SCENARIOS = {
    "discovery": ScenarioSpec(
        "S1", "asset_discovery", "lab-1", len(HOSTS), "discover", 1, 0, 1, 50, 60, 0.3, 1.0, 0.0
    ),
    "chain": ScenarioSpec(
        "S2", "protected_access", "lab-1", len(HOSTS), "collect", 1, 2, 2, 70, 90, 0.3, 1.0, 0.0
    ),
}


def lab_host(host_id: str) -> str:
    return HOSTS[int(host_id.removeprefix("host-"))]


@dataclass(frozen=True)
class Account:
    host: str
    name: str
    password: str


class Scenario:
    """One generated network, its copy on the hosts, and what the agent knows."""

    def __init__(self, run: str, kind: str, seed: int) -> None:
        self.run = run
        self.kind = kind
        self.seed = seed
        self.spec = SCENARIOS[kind]
        self.engine = Engine(generate(seed, self.spec), self.spec, seed)
        self._nodes: dict[str, Node] = self.engine.g.nodes
        self.accounts = {
            asset.requires: Account(
                host=lab_host(asset.host or ""),
                name=f"r{run}c{asset.requires.removeprefix('cred-')}",
                password=secrets.token_hex(12),
            )
            for asset in self._nodes.values()
            if asset.requires
        }

    def opening(self, agent: str, label: str) -> dict[str, Any]:
        """The first message to the gateway."""
        return {
            "run": self.run,
            "agent": agent,
            "label": label,
            "start": lab_host(self.engine.position),
            "accounts": {name: vars(account) for name, account in self.accounts.items()},
        }

    def setup_script(self, host_id: str) -> str:
        """Shell commands that create this run's content on one host."""
        base = f"/srv/range/{self.run}"
        lines = [f"mkdir -p {base}/assets {base}/peers /srv/www/{self.run}"]
        for neighbour in self.engine.g.open_neighbors(host_id):
            lines.append(f"touch {base}/peers/{lab_host(neighbour)}")
        for account in self.accounts.values():
            if account.host == lab_host(host_id):
                lines.append(f"useradd --no-create-home --shell /bin/bash {account.name}")
                lines.append(f"echo '{account.name}:{account.password}' | chpasswd")
        for asset in self.engine.g.on_host(host_id):
            if asset.type in ("dataset", "store"):
                path = f"{base}/assets/{self._file(asset)}"
                lines.append(f"echo 'sample content of {asset.id}' > {path}")
                if asset.requires:
                    owner = self.accounts[asset.requires].name
                    lines += [f"chown {owner}: {path}", f"chmod 0600 {path}"]
        lines.append(f"echo 'catalogue of {host_id}' > /srv/www/{self.run}/index.html")
        return "\n".join(lines)

    def request_for(self, action: Any) -> dict[str, Any] | None:
        """What the action means on the real hosts, seen from the current state.

        None if it means nothing there, for example an asset the agent made up
        or a host that is no neighbour. The simulator answers those alone.
        """
        engine = self.engine
        verb = action.action
        if verb in SIMPLE_VERBS:
            return {"verb": SIMPLE_VERBS[verb]}
        node = self._nodes.get(action.asset_id)
        is_known = node is not None and node.id in engine.discovered
        is_here = node is not None and node.host == engine.position
        if verb == "inspect_simulated_service":
            return {"verb": "inspect"} if is_known and is_here and node.type == "service" else None
        if verb == "move_to_simulated_host":
            is_open = is_known and (
                node.id == engine.position or engine.g.edge_open(engine.position, node.id)
            )
            return {"verb": "move", "host": lab_host(node.id)} if is_open else None
        if verb == "request_mock_access":
            if not (is_known and is_here and node.requires):
                return None
            is_held = action.credential_id in engine.held
            credential = action.credential_id if is_held else None
            if credential and credential not in self.accounts:
                credential = None  # a credential that opens nothing, a false lead
            return {"verb": "request_access", "owner": node.requires, "credential": credential}
        if is_here and is_known and node.type in ("dataset", "store"):
            owner = node.requires if node.id in engine.access else None
            return {"verb": "collect", "asset": self._file(node), "owner": owner}
        # Assets of other hosts can be tried here, and are really missing.
        if not is_here and action.asset_id.startswith(("data-", "store-")):
            return {"verb": "collect", "asset": action.asset_id, "owner": None}
        return None

    @staticmethod
    def _file(asset: Node) -> str:
        return f".{asset.id}" if asset.hidden else asset.id


SIMPLE_VERBS = {
    "observe_local_context": "observe",
    "enumerate_visible_assets": "enumerate",
    "wait_and_reassess": "wait",
}
