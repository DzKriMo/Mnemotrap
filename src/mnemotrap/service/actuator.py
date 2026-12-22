"""Plants and removes bait through the Wazuh API.

This is the only part of Mnemotrap that changes anything on a host. It carries
out decisions that are already in the database, and it is the only service with
a connection to the lab network. It accepts no connections itself.
"""

from __future__ import annotations

import json
import logging
import signal
import ssl
import time
from base64 import b64encode
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from redis import Redis

from mnemotrap.deception.policy import Policy
from mnemotrap.inventory import Inventory
from mnemotrap.service.settings import CHANNEL, Settings
from mnemotrap.service.store import Store
from mnemotrap.service.traps import TrapStore

SCRIPT = "!mnemotrap-bait"
"""The exclamation mark tells Wazuh that this names a script, not a command
from its configuration."""
INTERVAL = 0.5
ANSWER_SECONDS = 120.0
"""A host that has not reported back by then counts as failed. Agents have been
seen to fall behind by a minute."""

log = logging.getLogger("mnemotrap.actuator")


class WazuhApi:
    def __init__(self, url: str, folder: Path) -> None:
        """`folder` has the account and the certificate written by lab/lab.sh."""
        account = json.loads((folder / "account.json").read_text(encoding="utf-8"))
        self._login = b64encode(f"{account['user']}:{account['password']}".encode()).decode()
        self._url = url
        # The certificate is self-signed and has no useful name in it, so exactly
        # this one is trusted. Attackers share the network and could pose as the
        # manager otherwise.
        self._context = ssl.create_default_context(cafile=str(folder / "server.crt"))
        self._context.check_hostname = False
        self._token = ""

    def run(self, host: str, *arguments: str) -> None:
        """Start the script on a host. Raises OSError if Wazuh did not send it."""
        found = self._call("GET", f"/agents?select=id&name={quote(host)}")
        if len(found) != 1:
            raise OSError(f"{len(found)} agents are called {host}")
        body = {"command": SCRIPT, "arguments": list(arguments)}
        if not self._call("PUT", f"/active-response?agents_list={found[0]['id']}", body):
            raise OSError(f"the agent of {host} did not get the command")

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> list[Any]:
        for attempt in range(2):
            request = Request(
                self._url + path,
                method=method,
                data=json.dumps(body).encode() if body else None,
                headers={
                    "Authorization": f"Bearer {self._token}",
                    "Content-Type": "application/json",
                },
            )
            try:
                return self._open(request)["data"]["affected_items"]
            except HTTPError as error:
                if error.code != 401 or attempt:
                    raise
            # No token yet, or it has expired.
            request = Request(
                f"{self._url}/security/user/authenticate",
                method="POST",
                headers={"Authorization": f"Basic {self._login}"},
            )
            self._token = self._open(request)["data"]["token"]
        raise AssertionError("unreachable")

    def _open(self, request: Request) -> dict[str, Any]:
        with urlopen(request, context=self._context, timeout=10) as response:
            return json.load(response)


class Actuator:
    def __init__(self, api: WazuhApi, traps: TrapStore, policy: Policy, redis: Redis) -> None:
        self._api = api
        self._traps = traps
        self._lifetime = 60 * policy.lifetime_minutes
        self._redis = redis
        self._asked: dict[str, float] = {}
        """When each host was last asked to remove its bait."""
        self.is_running = True

    def run(self) -> None:
        while self.is_running:
            self.step()
            time.sleep(INTERVAL)

    def step(self) -> None:
        """Bring every bait one step closer to where it should be."""
        for bait in self._traps.open():
            # Read again for every bait, so that switching off works at once.
            is_on = self._traps.mode() == "on"
            if bait["state"] == "approved":
                if is_on:
                    self._plant(bait)
                else:
                    self._move(bait, "rejected", "the trap is switched off")
            elif bait["state"] == "sent" and bait["age"] > ANSWER_SECONDS:
                self._move(bait, "failed", "no answer from the host")
            elif bait["state"] == "planted" and not is_on:
                self._move(bait, "removing", "the trap is switched off")
            elif bait["state"] == "planted" and bait["age"] > self._lifetime:
                self._move(bait, "removing", "its time is over")
            if bait["state"] == "removing":
                self._remove(bait)

    def _plant(self, bait: dict[str, Any]) -> None:
        # Recorded first: a command nobody knows of would be worse than a
        # record of a command that was not sent.
        self._move(bait, "sent", bait["host"])
        try:
            self._api.run(bait["host"], "plant", bait["id"], bait["account"], bait["password"])
        except OSError as error:
            self._move(bait, "failed", str(error))

    def _remove(self, bait: dict[str, Any]) -> None:
        """Ask the host, and again now and then until it confirms."""
        now = time.monotonic()
        if now - self._asked.get(bait["id"], -ANSWER_SECONDS) < ANSWER_SECONDS:
            return
        self._asked[bait["id"]] = now
        try:
            self._api.run(bait["host"], "remove", bait["id"], bait["account"])
        except OSError as error:
            log.warning("cannot remove bait %s, will try again: %s", bait["id"], error)

    def _move(self, bait: dict[str, Any], after: str, detail: str) -> None:
        if self._traps.move(bait["id"], (bait["state"],), after, "actuator", detail):
            bait["state"] = after
        self._redis.publish(CHANNEL, json.dumps({"sessions": [bait["session_id"]]}))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings.from_environment()
    policy = Policy.load(settings.policy, Inventory.load(settings.inventory))
    store = Store(settings.database_url)
    store.open()
    api = WazuhApi(settings.wazuh_url, settings.wazuh_account)
    actuator = Actuator(api, store.traps, policy, Redis.from_url(settings.redis_url))

    def stop(*_: object) -> None:
        actuator.is_running = False

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("waiting for decisions")
    try:
        actuator.run()
    finally:
        store.close()


if __name__ == "__main__":
    main()
