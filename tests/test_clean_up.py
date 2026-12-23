"""Removing all bait before the platform goes."""

from typing import Any

import pytest

from mnemotrap.service import clean_up


class Hosts:
    """Stands in for the store. Hosts confirm one bait in every `pace` looks."""

    def __init__(self, baits: int, pace: int, confirming: int) -> None:
        self.left = baits
        self._pace = pace
        self._confirming = confirming
        self._looks = 0
        self.mode = "on"

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def count_in_place(self) -> int:
        self._looks += 1
        if self._confirming and self._looks % self._pace == 0:
            self.left -= 1
            self._confirming -= 1
        return self.left

    def open(self) -> list[dict[str, Any]]:
        return [{"id": f"{n:06x}", "host": "web-01"} for n in range(self.left)]


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]
    monkeypatch.setattr(clean_up.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(
        clean_up.time, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds)
    )


def test_many_baits_may_take_longer_than_the_patience() -> None:
    hosts = Hosts(baits=230, pace=4, confirming=230)
    assert clean_up.remove_all(hosts, patience=60) == []
    assert hosts.mode == "off"


def test_what_no_host_confirms_is_named() -> None:
    hosts = Hosts(baits=5, pace=2, confirming=3)
    assert clean_up.remove_all(hosts, patience=60) == ["000000 on web-01", "000001 on web-01"]
