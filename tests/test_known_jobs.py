"""Which sessions count as listed jobs, and what ends that."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from mnemotrap.actions import Action, Evidence, Status, Verb
from mnemotrap.inventory import Inventory
from mnemotrap.known_jobs import JobWatch, KnownJobs, Membership
from mnemotrap.sessioniser.sessioniser import Session

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
BACKUP, SCANNER, STRANGER = "10.77.1.65", "10.77.1.193", "10.77.0.101"


@pytest.fixture
def known(inventory: Inventory) -> KnownJobs:
    return KnownJobs.load(ROOT / "deploy" / "known-jobs.yaml", inventory)


def login(
    host: str, account: str, origin: str = BACKUP, verb: Verb = Verb.REQUEST_ACCESS
) -> Action:
    return Action(
        time=START,
        verb=verb,
        target=f"ssh://{account}@{host}",
        status=Status.OK,
        host=host,
        origin=origin,
        account=account,
        rule="r",
        evidence=Evidence(fingerprint="0" * 16, line=""),
    )


def inside(verb: Verb, account: str = "archiver", host: str = "web-01") -> Action:
    """Done in a login on the host, so the host itself is the origin."""
    action = login(host, account, host, verb)
    return action.model_copy(update={"login_session": "7", "target": f"file://{host}/etc"})


def watch(known: KnownJobs, origin: str, *actions: Action) -> list[Membership | None]:
    session = Session("s", origin, START, START)
    watch = JobWatch(known)
    found = []
    for action in actions:
        session.actions.append(action)
        found.append(watch.add(session, action))
    return found


def test_a_job_is_known_from_its_first_action(known: KnownJobs) -> None:
    pause = inside(Verb.WAIT)
    actions = [login("web-01", "archiver"), inside(Verb.COLLECT), pause, login("db-01", "archiver")]
    assert watch(known, BACKUP, *actions) == [Membership("Backup")] * 4


def test_the_right_login_from_elsewhere_is_no_job(known: KnownJobs) -> None:
    assert watch(known, STRANGER, login("web-01", "archiver", STRANGER)) == [None]
    assert watch(known, "web-01", inside(Verb.COLLECT)) == [None]


@pytest.mark.parametrize(
    "stray",
    [
        inside(Verb.OBSERVE),
        inside(Verb.COLLECT, account="deploy"),
        login("web-01", "root"),
        login("vault-01", "archiver"),
        login("file-01", "archiver", "web-01", Verb.MOVE),
        login("file-01", "archiver", "web-01"),
    ],
    ids=["looks around", "other user", "other login", "decoy", "moves on", "tries to move on"],
)
def test_anything_else_ends_it_for_good(known: KnownJobs, stray: Action) -> None:
    found = watch(known, BACKUP, login("web-01", "archiver"), stray, inside(Verb.COLLECT))
    assert found == [Membership("Backup"), *[Membership("Backup", left_at=2)] * 2]
    assert not found[-1].is_known


def test_only_the_listed_scanner_may_try_the_decoy(known: KnownJobs) -> None:
    [found] = watch(known, SCANNER, login("vault-01", "root", SCANNER))
    assert found.is_known
    [found] = watch(known, SCANNER, login("vault-01", "backup-3f9a2c", SCANNER))
    assert not found.is_known, "that is the login from a bait"


def test_without_a_list_nothing_is_known() -> None:
    assert watch(KnownJobs(), BACKUP, login("web-01", "archiver")) == [None]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"hosts": ["web-02"]}, "web-02"),
        ({"sources": ["10.77.0.8/29"]}, "monitored hosts"),
        ({"sources": ["10.77.1.96/27"]}, "share an address"),
        ({"sources": []}, "sources"),
        ({"verbs": ["delete"]}, "verbs"),
        ({"account": ["root"]}, "account"),
    ],
)
def test_mistakes_in_the_list_are_reported(
    tmp_path: Path, inventory: Inventory, change: dict[str, list[str]], problem: str
) -> None:
    content = yaml.safe_load((ROOT / "deploy" / "known-jobs.yaml").read_text(encoding="utf-8"))
    content["jobs"]["Backup"] |= change
    file = tmp_path / "known-jobs.yaml"
    file.write_text(yaml.safe_dump(content), encoding="utf-8")
    with pytest.raises((ValueError, ValidationError), match=problem):
        KnownJobs.load(file, inventory)


def test_an_empty_list_is_allowed(tmp_path: Path, inventory: Inventory) -> None:
    file = tmp_path / "known-jobs.yaml"
    file.write_text("# nothing yet\n", encoding="utf-8")
    assert KnownJobs.load(file, inventory) == KnownJobs()
