"""Create the Wazuh API account Mnemotrap plants bait and reports alarms with.

    docker compose exec -T wazuh python3 - < manager/api_user.py

Prints the account as JSON. It may list agents, start active responses and send
events, nothing else. The two administrators that come with the image have well-known
passwords and share a network with the attackers, so those passwords change.
Prints nothing if that has already happened.
"""

import json
import secrets
import ssl
import sys
from base64 import b64encode
from urllib.error import HTTPError
from urllib.request import Request, urlopen

URL = "https://localhost:55000"
NAME = "mnemotrap"
RIGHTS = {
    "actions": ["active-response:command", "agent:read", "event:ingest"],
    # Events belong to no agent, which Wazuh writes as stars.
    "resources": ["agent:id:*", "*:*:*"],
    "effect": "allow",
}
CONTEXT = ssl._create_unverified_context()  # the manager talks to itself


def new_password() -> str:
    """The API wants all four kinds of characters."""
    return "Aa1-" + secrets.token_urlsafe(24)


def token(name: str, password: str) -> str:
    login = b64encode(f"{name}:{password}".encode()).decode()
    request = Request(
        f"{URL}/security/user/authenticate?raw=true",
        method="POST",
        headers={"Authorization": f"Basic {login}"},
    )
    return urlopen(request, context=CONTEXT, timeout=30).read().decode()


def main() -> None:
    try:
        bearer = token("wazuh", "wazuh")
    except HTTPError as error:
        if error.code == 401:
            return
        raise

    def call(method: str, path: str, body: dict | None = None) -> dict:
        request = Request(
            URL + path,
            method=method,
            data=json.dumps(body).encode() if body else None,
            headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
        )
        answer = json.load(urlopen(request, context=CONTEXT, timeout=30))
        if answer.get("error"):
            sys.exit(f"{method} {path}: {json.dumps(answer)[:400]}")
        return answer["data"]["affected_items"][0]

    password = new_password()
    user = call("POST", "/security/users", {"username": NAME, "password": password})["id"]
    role = call("POST", "/security/roles", {"name": NAME})["id"]
    policy = call("POST", "/security/policies", {"name": NAME, "policy": RIGHTS})["id"]
    call("POST", f"/security/roles/{role}/policies?policy_ids={policy}")
    call("POST", f"/security/users/{user}/roles?role_ids={role}")

    try:  # keeps its password when Wazuh's own dashboard set one
        token("wazuh-wui", "wazuh-wui")
        call("PUT", "/security/users/2", {"password": new_password()})
    except HTTPError:
        pass
    call("PUT", "/security/users/1", {"password": new_password()})
    print(json.dumps({"user": NAME, "password": password}))


if __name__ == "__main__":
    main()
