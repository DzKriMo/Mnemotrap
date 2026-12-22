"""Reads recorded Wazuh archives (archives.json, optionally gzipped)."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mnemotrap.actions import Action
from mnemotrap.mapper import decoy
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.mapper import Mapper

MANAGER_ID = "000"


def read_event(record: dict[str, Any]) -> RawEvent | None:
    """An event of a monitored host or the decoy. The manager's own are skipped."""
    if record["agent"]["id"] != MANAGER_ID:
        return RawEvent.from_wazuh(record)
    return decoy.parse(record) if record.get("location") == decoy.LOCATION else None


def read_archive(path: Path) -> Iterator[RawEvent]:
    """Events from monitored hosts and the decoy, in file order."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as lines:
        for line in lines:
            if event := read_event(json.loads(line)):
                yield event


def map_archive(mapper: Mapper, path: Path) -> list[Action]:
    """All actions in a recording, in the order they happened."""
    found = [item for event in read_archive(path) for item in mapper.map(event)]
    actions = [item for item in found + mapper.flush() if isinstance(item, Action)]
    return sorted(actions, key=lambda action: action.time)
