"""Reads the log of the decoy, a Cowrie SSH server.

The decoy has no Wazuh agent. The manager reads its log file, so the events
carry the manager's name and the decoy's own is inside.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any
from urllib.parse import quote

from mnemotrap.actions import Action, Evidence, SshArrival, Status, Verb
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.event import RawEvent

SOURCE = "cowrie"
LOCATION = "/decoy-logs/cowrie.json"
RULE = "decoy-login"


def parse(record: dict[str, Any]) -> RawEvent:
    """The password is dropped. Somebody may type a real one by mistake."""
    entry = json.loads(record["full_log"])
    if "password" in entry:
        entry["password"] = "(removed)"
        entry.pop("message", None)
    line = json.dumps(entry)
    return RawEvent(
        host=entry["sensor"],
        source=SOURCE,
        kind=f"decoy:{entry['eventid']}",
        message=line,
        time=datetime.fromisoformat(entry["timestamp"]),
        received=datetime.fromisoformat(record["timestamp"]),
        evidence=Evidence(fingerprint=hashlib.sha256(line.encode()).hexdigest()[:16], line=line),
        # One number per connection, like the server process of a real host.
        process=int(entry["session"], 16) if entry.get("session") else None,
    )


def read(event: RawEvent, inventory: Inventory) -> Action | SshArrival | None:
    """A connection or a login attempt. What follows inside is not mapped."""
    entry = json.loads(event.message)
    kind = entry["eventid"]
    if event.process is None or not entry.get("src_ip"):
        return None
    lab_host = inventory.name_of(entry["src_ip"])
    origin = lab_host or entry["src_ip"]
    if kind == "cowrie.session.connect":
        return SshArrival(time=event.time, host=event.host, process=event.process, origin=origin)
    if kind not in ("cowrie.login.success", "cowrie.login.failed"):
        return None
    is_open = kind.endswith("success")
    return Action(
        time=event.time,
        verb=Verb.MOVE if is_open and lab_host else Verb.REQUEST_ACCESS,
        target=f"ssh://{quote(entry['username'], safe='')}@{event.host}",
        status=Status.OK if is_open else Status.DENIED,
        host=event.host,
        origin=origin,
        account=entry["username"],
        process=event.process,
        rule=RULE,
        evidence=event.evidence,
    )
