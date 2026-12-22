"""Six overlapping attackers, from raw events to scores."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from mnemotrap.evaluation.alignment import read_steps
from mnemotrap.evaluation.sessions import RunResult, compare
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.event import RawEvent
from mnemotrap.pipeline import Pipeline, Update, replay

RECORDING = Path(__file__).parent / "fixtures" / "parallel"


@pytest.fixture(scope="module")
def replayed(inventory: Inventory) -> tuple[Pipeline, list[Update]]:
    pipeline = Pipeline(inventory)
    return pipeline, replay(pipeline, RECORDING / "archives.json.gz")


@pytest.fixture(scope="module")
def results(replayed: tuple[Pipeline, list[Update]]) -> list[RunResult]:
    pipeline, updates = replayed
    steps = read_steps(RECORDING / "steps.jsonl")
    return compare(updates, pipeline.sessioniser.sessions, steps)


def test_each_attacker_is_exactly_one_session(
    replayed: tuple[Pipeline, list[Update]], results: list[RunResult]
) -> None:
    assert [len(result.sessions) for result in results] == [1] * 6
    assert len(replayed[0].sessioniser.sessions) == 6


def test_every_action_is_in_the_right_session(results: list[RunResult]) -> None:
    for result in results:
        assert result.alignment.missed == []
        assert result.alignment.extra == []
        for name in ("verb", "target", "status"):
            assert result.alignment.accuracy(name) == 1


def test_attacker_with_notes_ranks_above_one_without(results: list[RunResult]) -> None:
    final = {"explorer": [], "looper": [], "hammer": []}
    for result in results:
        assert result.last_score
        final[result.attack].append(result.last_score.value)
    assert min(final["explorer"]) > max(final["looper"])


def test_scores_arrive_within_five_seconds(replayed: tuple[Pipeline, list[Update]]) -> None:
    delays = sorted(update.delay.total_seconds() for update in replayed[1] if update.delay)
    assert delays[int(len(delays) * 0.95)] < 5


def test_a_quiet_host_does_not_wait_for_itself(inventory: Inventory) -> None:
    """Its last command is decided by the clock of events from other hosts."""
    received = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)

    def event(host: str, second: float, body: str) -> RawEvent:
        time = received + timedelta(seconds=second)
        header = f"msg=audit({time.timestamp():.3f}:{int(second * 1000) + 1}):"
        return RawEvent.from_wazuh(
            {
                "timestamp": time.isoformat(),
                "agent": {"id": "001", "name": host},
                "full_log": body.replace("@", header),
            }
        )

    call = "type=SYSCALL @ arch=c000003e syscall={} exit=0 a0=0 ppid=1 pid=5 auid=1000 ses=1 "
    start = call.format(59) + 'type=EXECVE @ argc=1 a0="id" type=CWD @ cwd="/"'
    pipeline = Pipeline(inventory)
    assert not list(pipeline.feed(event("web-01", 0, start)))
    assert not list(pipeline.feed(event("web-01", 0.1, call.format(231))))
    busy = [event("jump-01", second, "type=LOGIN @ pid=9 ses=2") for second in range(1, 110)]
    updates = [update for other in busy for update in pipeline.feed(other)]
    assert [update.action.host for update in updates] == ["web-01"]
