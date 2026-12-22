"""The mapper on a complete lab recording, scored against the attacker's log."""

from pathlib import Path

import pytest

from mnemotrap.actions import Verb
from mnemotrap.evaluation.alignment import Alignment, Step, align
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import read_archive
from mnemotrap.mapper.mapper import Mapper

SSH_VERBS = {Verb.REQUEST_ACCESS, Verb.MOVE}


@pytest.fixture(scope="module")
def alignment(recording: Path, inventory: Inventory) -> Alignment:
    lines = (recording / "steps.jsonl").read_text(encoding="utf-8").splitlines()
    steps = [Step.model_validate_json(line) for line in lines]
    mapper = Mapper(inventory)
    events = read_archive(recording / "archives.json.gz")
    return align(steps, [action for event in events for action in mapper.map(event)])


def test_every_ssh_step_is_mapped_correctly(alignment: Alignment) -> None:
    pairs = [(step, action) for step, action in alignment.pairs if step.verb in SSH_VERBS]
    assert len(pairs) == 17
    assert not [step for step in alignment.missed if step.verb in SSH_VERBS]
    for step, action in pairs:
        assert (action.verb, action.target, action.status) == (step.verb, step.target, step.status)


def test_no_action_without_a_step(alignment: Alignment) -> None:
    assert alignment.extra == []


def test_every_ssh_and_lifecycle_event_is_accounted_for(
    recording: Path, inventory: Inventory
) -> None:
    mapper = Mapper(inventory)
    for event in read_archive(recording / "archives.json.gz"):
        mapper.map(event)
    allowed = {"audit:SYSCALL:mt_exec", "audit:SYSCALL:mt_connect", "audit:SYSCALL:mt_data"}
    assert set(mapper.coverage.unmapped) <= allowed
