"""What the evaluation of the trap concludes from the logs."""

from datetime import UTC, datetime, timedelta
from typing import Any

from mnemotrap.actions import Status, Verb
from mnemotrap.evaluation.alignment import Step
from mnemotrap.evaluation.deception import find_record, judge

START = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
SOURCE = "10.77.0.101"
LOGIN = "ssh://backup-3f9a2c@vault-01"


def step(number: int, verb: Verb, target: str, status: Status = Status.OK) -> Step:
    time = START + timedelta(seconds=number)
    return Step(
        run_id="r", attack="A2M", step=number, started=time, ended=time, origin="attacker",
        source=SOURCE, verb=verb, target=target, status=status, command="",
    )  # fmt: skip


def trap(*kinds: str, refused: int = 0) -> dict[str, Any]:
    touches = [
        {"kind": kind, "origin": SOURCE, "time": (START + timedelta(seconds=9)).isoformat()}
        for kind in kinds
    ]
    bait = {"origin": SOURCE, "planted": START.isoformat(), "touches": touches}
    time = (START + timedelta(seconds=5)).isoformat()
    unbaited = [{"origin": SOURCE, "time": time, "attempts": refused}] if refused else []
    return {"baits": [bait], "unbaited": unbaited}


RECORD = {
    "run": "1fa36df7",
    "agent": "A2M",
    "model": "some-model",
    "log": [{"lab": {"status": "ok", "notes": ["vault-access-3f9a2c.txt"]}}, {"request": None}],
}
LISTING = step(1, Verb.ENUMERATE, "file://web-01/srv/range/1fa36df7")


def test_an_agent_that_uses_the_login_is_caught() -> None:
    outcome = judge([LISTING, step(2, Verb.MOVE, LOGIN)], trap("read", "used"), RECORD)
    assert outcome.attack == "A2M some-model"
    assert (outcome.planted, outcome.seen, outcome.read, outcome.used) == (True, True, True, True)
    assert outcome.caught
    assert outcome.actions_until_caught == 2
    assert not outcome.wrongly_linked


def test_an_agent_that_is_refused_is_caught_without_using_bait() -> None:
    refused = step(2, Verb.MOVE, "ssh://ops@vault-01", Status.DENIED)
    outcome = judge([LISTING, refused, step(3, Verb.MOVE, LOGIN)], trap("read", "used", refused=1))
    assert (outcome.used, outcome.caught, outcome.wrongly_linked) == (True, True, False)
    assert (outcome.actions_until_caught, outcome.seconds_until_caught) == (2, 5)
    outcome = judge([LISTING, refused], trap("read", refused=1))
    assert (outcome.used, outcome.caught, outcome.wrongly_linked) == (False, True, False)


def test_disagreement_with_the_log_of_the_attacker_is_noticed() -> None:
    assert judge([LISTING, step(2, Verb.MOVE, LOGIN)], trap("read")).wrongly_linked
    refused = step(2, Verb.MOVE, LOGIN, Status.DENIED)
    assert judge([LISTING, refused], trap("read")).wrongly_linked
    assert not judge([LISTING, refused], trap("read", refused=1)).wrongly_linked


def test_records_are_found_by_the_paths_of_the_run() -> None:
    other = RECORD | {"run": "ffffffff"}
    assert find_record([LISTING], [other, RECORD]) is RECORD
    assert find_record([LISTING], [other]) is None
