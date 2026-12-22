"""The mapper on complete lab recordings, scored against the attacker's log."""

from pathlib import Path

import pytest

from mnemotrap.evaluation.alignment import Alignment, Step, align
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import map_archive
from mnemotrap.mapper.mapper import Mapper

FIXTURES = Path(__file__).parent / "fixtures"


def evaluate(name: str, inventory: Inventory) -> tuple[Alignment, Mapper]:
    folder = FIXTURES / name
    lines = (folder / "steps.jsonl").read_text(encoding="utf-8").splitlines()
    mapper = Mapper(inventory)
    actions = map_archive(mapper, folder / "archives.json.gz")
    return align([Step.model_validate_json(line) for line in lines], actions), mapper


@pytest.mark.parametrize("name", ["development", "heldout"])
def test_verbs_and_targets_are_right_and_nothing_is_invented(
    name: str, inventory: Inventory
) -> None:
    result, _ = evaluate(name, inventory)
    assert result.accuracy("verb") == 1
    assert result.accuracy("target") == 1
    assert result.extra == []


def test_development_set_misses_only_closed_ports_probed_from_outside(
    inventory: Inventory,
) -> None:
    result, mapper = evaluate("development", inventory)
    assert result.accuracy("status") == 1
    assert {(step.origin, step.status) for step in result.missed} == {("attacker", "unreachable")}
    assert mapper.coverage.unmapped.total() == 0


def test_heldout_set_stays_at_the_reported_level(inventory: Inventory) -> None:
    result, mapper = evaluate("heldout", inventory)
    assert result.missed == []
    assert result.accuracy("status") >= 40 / 42
    assert mapper.coverage.rate >= 0.875
