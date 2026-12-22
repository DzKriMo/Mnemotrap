"""Six overlapping attackers, from raw events to scores."""

from pathlib import Path

import pytest

from mnemotrap.evaluation.alignment import read_steps
from mnemotrap.evaluation.sessions import RunResult, compare
from mnemotrap.inventory import Inventory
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
