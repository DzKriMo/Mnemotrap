"""What counts as an alarm when nobody is attacking."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mnemotrap.actions import Action, Evidence, Status, Verb
from mnemotrap.detector.model import Score
from mnemotrap.evaluation.false_alarms import observe, read_runs
from mnemotrap.known_jobs import Membership
from mnemotrap.pipeline import Update
from mnemotrap.sessioniser.sessioniser import Session

START = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
NOTE = "file://web-01/home/sysop/notes/vault-access-3f9a2c.txt"
LOGIN = "ssh://backup-3f9a2c@vault-01"
BAIT = {"session_id": "a", "file_target": NOTE, "login_target": LOGIN}


def session(name: str, origin: str, *targets: str) -> Session:
    actions = [
        Action(
            time=START + timedelta(seconds=number),
            verb=Verb.COLLECT,
            target=target,
            status=Status.OK,
            host="web-01",
            rule="decoy-login" if target.endswith("@vault-01") else "r",
            evidence=Evidence(fingerprint=f"{number:016x}", line=""),
        )
        for number, target in enumerate(targets)
    ]
    return Session(name, origin, START, START, actions)


def scored(session: Session, value: float) -> Update:
    score = Score(value, {}, {})
    return Update(session, session.actions[0], 25, score, score, None)


def test_the_highest_score_counts() -> None:
    admin, other = session("a", "10.77.1.1", NOTE, LOGIN), session("b", "10.77.1.2", NOTE)
    updates = [scored(admin, 0.7), scored(admin, 0.9), scored(admin, 0.4), scored(other, 1.0)]
    found = observe("10.77.1.1", [admin, other], updates, [])
    assert (found.sessions, found.actions, found.highest_score) == (1, 2, 0.9)
    assert observe("10.77.1.2", [admin, other], [], []).highest_score is None


def test_reading_bait_is_no_alarm_but_the_decoy_is() -> None:
    def judge(*sessions: Session) -> tuple[bool, bool]:
        found = observe("10.77.1.1", sessions, [], [BAIT])
        return found.has_read_bait, found.is_caught

    reader = session("a", "10.77.1.1", NOTE)
    assert judge(reader) == (True, False)
    assert judge(session("a", "10.77.1.1", "ssh://root@vault-01")) == (False, True)
    assert judge(reader, session("b", "10.77.1.2", LOGIN)) == (True, True), "its bait was used"


def test_a_known_job_may_try_the_decoy_but_not_use_bait() -> None:
    def judge(left_at: int | None, target: str) -> tuple[bool, bool]:
        found = session("b", "10.77.1.1", target)
        update = Update(found, found.actions[0], 1, None, None, None, Membership("Scan", left_at))
        behaviour = observe("10.77.1.1", [found], [update], [BAIT])
        return behaviour.is_known_job, behaviour.is_caught

    assert judge(None, "ssh://root@vault-01") == (True, False)
    assert judge(1, "ssh://root@vault-01") == (False, True)
    assert judge(None, LOGIN) == (True, True)


def test_runs_of_the_office_and_of_attackers_are_read(tmp_path: Path) -> None:
    records: list[dict[str, Any]] = [
        {"activity": "backup", "source": "10.77.1.1"},
        {"attack": "A2M", "source": "10.77.0.101"},
        {"attack": "A2M", "source": "10.77.0.101"},
    ]
    file = tmp_path / "runs.jsonl"
    file.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
    assert read_runs(file) == {"10.77.1.1": "backup", "10.77.0.101": "A2M"}
