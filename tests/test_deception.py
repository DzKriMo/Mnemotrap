"""Bait, the policy that sets it, and the log of the decoy."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from mnemotrap.actions import Action, Evidence, SshArrival, Status, Verb
from mnemotrap.deception.bait import Bait
from mnemotrap.deception.policy import Policy
from mnemotrap.detector.model import Score
from mnemotrap.inventory import Inventory
from mnemotrap.mapper.archive import read_event
from mnemotrap.mapper.mapper import Mapper
from mnemotrap.pipeline import Pipeline
from mnemotrap.sessioniser.sessioniser import Session

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


@pytest.fixture
def policy(inventory: Inventory) -> Policy:
    return Policy.load(ROOT / "deploy" / "policy.yaml", inventory)


def command(number: int, host: str, login_session: str | None = "1") -> Action:
    return Action(
        time=START + timedelta(seconds=number),
        verb=Verb.OBSERVE,
        target=f"host://{host}/identity",
        status=Status.OK,
        host=host,
        account="deploy",
        login_session=login_session,
        rule="r",
        evidence=Evidence(fingerprint=f"{number:016x}", line=""),
    )


def session(*hosts: str) -> Session:
    actions = [command(number, host) for number, host in enumerate(hosts)]
    return Session("s", "10.77.0.101", START, START, actions)


def wants(policy: Policy, *hosts: str, score: float | None = None) -> bool:
    found = session(*hosts)
    value = None if score is None else Score(score, {}, {})
    return policy.wants_bait(found, found.actions[-1], value)


def test_bait_is_set_on_arrival_at_another_host(policy: Policy) -> None:
    assert wants(policy, *["jump-01"] * 5, "web-01")
    assert not wants(policy, *["jump-01"] * 5)
    assert not wants(policy, *["jump-01"] * 2, "web-01"), "too early to tell"
    assert not wants(policy, *["jump-01"] * 5, *["web-01"] * 4), "has looked around already"


def test_who_never_moves_gets_bait_later(policy: Policy) -> None:
    assert not wants(policy, *["jump-01"] * 19)
    assert wants(policy, *["jump-01"] * 20)


def test_no_bait_outside_a_login_or_on_the_decoy(policy: Policy) -> None:
    found = session(*["jump-01"] * 30)
    refused = command(31, "jump-01", None).model_copy(update={"status": Status.DENIED})
    assert not policy.wants_bait(found, refused, None)
    assert not wants(policy, *["jump-01"] * 30, "vault-01")


def test_low_scores_are_left_alone(policy: Policy) -> None:
    strict = policy.model_copy(update={"minimum_score": 0.5})
    assert not wants(strict, *["jump-01"] * 30, score=0.4)
    assert wants(strict, *["jump-01"] * 30, score=0.6)
    assert wants(strict, *["jump-01"] * 30), "without a score there is nothing to compare"


def test_policy_rejects_unknown_hosts(tmp_path: Path, inventory: Inventory) -> None:
    text = (ROOT / "deploy" / "policy.yaml").read_text(encoding="utf-8")
    file = tmp_path / "policy.yaml"
    file.write_text(text.replace("decoy: vault-01", "decoy: vault-02"), encoding="utf-8")
    with pytest.raises(ValueError, match="vault-02"):
        Policy.load(file, inventory)
    file.write_text(text.replace("[web-01,", "[vault-01,"), encoding="utf-8")
    with pytest.raises(ValidationError):
        Policy.load(file, inventory)


def test_bait_is_unique_and_reading_it_counts_as_collecting(inventory: Inventory) -> None:
    baits = [Bait.create("s", "web-01", "deploy", "vault-01") for _ in range(50)]
    assert len({bait.id for bait in baits}) == len({bait.password for bait in baits}) == 50
    path = baits[0].file_target.removeprefix("file://web-01")
    assert inventory.is_sensitive("web-01", path)
    assert not inventory.is_sensitive("web-01", "/home/deploy/other.txt")


def decoy(second: float, kind: str, **fields: object) -> dict:
    """An archive record of the decoy's log, as the Wazuh manager writes it."""
    entry = {
        "eventid": f"cowrie.{kind}",
        "sensor": "vault-01",
        "session": "0a1b2c3d4e5f",
        "src_ip": "10.77.0.140",
        "timestamp": (START + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        **fields,
    }
    return {
        "timestamp": (START + timedelta(seconds=second + 1)).isoformat(),
        "agent": {"id": "000", "name": "wazuh"},
        "location": "/decoy-logs/cowrie.json",
        "full_log": json.dumps(entry),
    }


def test_decoy_logins_are_actions_without_the_password(mapper: Mapper) -> None:
    login = {"username": "backup-3f9a2c", "password": "S3cretS3cretS3cr"}
    event = read_event(decoy(1, "login.success", **login, message="login with S3cretS3cretS3cr"))
    [action] = mapper.map(event)
    assert (action.verb, action.target, action.status) == (
        Verb.REQUEST_ACCESS,
        "ssh://backup-3f9a2c@vault-01",
        Status.OK,
    )
    assert "S3cret" not in action.evidence.line
    [denied] = mapper.map(read_event(decoy(2, "login.failed", username="a b", password="x")))
    assert (denied.target, denied.status) == ("ssh://a%20b@vault-01", Status.DENIED)


def test_decoy_connections_from_lab_hosts_are_followed(mapper: Mapper) -> None:
    [arrival] = mapper.map(read_event(decoy(1, "session.connect", src_ip="10.77.0.11")))
    assert isinstance(arrival, SshArrival)
    assert (arrival.host, arrival.origin) == ("vault-01", "web-01")
    login = decoy(2, "login.success", src_ip="10.77.0.11", username="u", password="p")
    [move] = mapper.map(read_event(login))
    assert (move.verb, move.process) == (Verb.MOVE, arrival.process)


def test_other_events_of_the_manager_are_skipped(mapper: Mapper) -> None:
    record = decoy(1, "login.success", username="u", password="p")
    assert read_event(record | {"location": "/var/ossec/logs/ossec.log"}) is None
    assert mapper.map(read_event(decoy(1, "command.input", input="id"))) == []


def test_a_new_address_on_the_decoy_is_a_session(inventory: Inventory) -> None:
    pipeline = Pipeline(inventory)
    login = {"username": "backup-3f9a2c", "password": "x"}
    for record in (decoy(0, "session.connect"), decoy(1, "login.success", **login)):
        list(pipeline.feed(read_event(record)))
    list(pipeline.finish())
    [found] = pipeline.sessioniser.sessions
    assert found.origin == "10.77.0.140"
