from datetime import UTC, datetime, timedelta

from mnemotrap.actions import Action, Evidence, Status, Verb
from mnemotrap.evaluation.alignment import Step, align

START = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
EVIDENCE = Evidence(fingerprint="e" * 16, line="")


def step(number: int, seconds: float, verb: Verb = Verb.OBSERVE) -> Step:
    started = START + timedelta(seconds=seconds)
    return Step(
        run_id="r", attack="a", step=number, started=started,
        ended=started + timedelta(milliseconds=100), origin="attacker",
        verb=verb, target="host://web-01", status=Status.OK, command="",
    )  # fmt: skip


def action(seconds: float, verb: Verb = Verb.OBSERVE) -> Action:
    return Action(
        time=START + timedelta(seconds=seconds), verb=verb, target="host://web-01",
        status=Status.OK, host="web-01", rule="r", evidence=EVIDENCE,
    )  # fmt: skip


def test_wrong_verb_is_an_error_not_a_miss() -> None:
    result = align([step(1, 0)], [action(0.05, Verb.COLLECT)])
    assert not result.missed
    assert not result.extra
    assert result.accuracy("verb") == 0
    assert result.accuracy("target") == 1
    assert result.confusion == {(Verb.OBSERVE, Verb.COLLECT): 1}


def test_agreeing_action_wins_when_several_fit() -> None:
    result = align([step(1, 0)], [action(0.01, Verb.INSPECT), action(0.02)])
    assert result.accuracy("verb") == 1
    assert [extra.verb for extra in result.extra] == [Verb.INSPECT]


def test_action_outside_the_step_is_extra() -> None:
    result = align([step(1, 0)], [action(5)])
    assert len(result.missed) == len(result.extra) == 1
