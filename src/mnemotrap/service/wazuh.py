"""Client for the few calls to the Wazuh API that Mnemotrap needs."""

from __future__ import annotations

import json
import ssl
from base64 import b64encode
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

SCRIPT = "!mnemotrap-bait"
"""The exclamation mark tells Wazuh that this names a script, not a command
from its configuration."""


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

    def send_events(self, events: list[str]) -> None:
        """Hand events to Wazuh's rules. Raises OSError unless it took all of them."""
        if len(self._call("POST", "/events", {"events": events})) != len(events):
            raise OSError("Wazuh refused some of the events")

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
