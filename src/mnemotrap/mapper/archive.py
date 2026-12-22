"""Reads recorded Wazuh archives (archives.json, optionally gzipped)."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from pathlib import Path

from mnemotrap.actions import Action
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.mapper import Mapper

MANAGER_ID = "000"


def read_archive(path: Path) -> Iterator[RawEvent]:
    """Events from monitored hosts, in file order. Manager events are skipped."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as lines:
        for line in lines:
            record = json.loads(line)
            if record["agent"]["id"] != MANAGER_ID:
                yield RawEvent.from_wazuh(record)


def map_archive(mapper: Mapper, path: Path) -> list[Action]:
    """All actions in a recording, in the order they happened."""
    actions = [action for event in read_archive(path) for action in mapper.map(event)]
    return sorted(actions + mapper.flush(), key=lambda action: action.time)
