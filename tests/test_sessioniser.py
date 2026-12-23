from datetime import UTC, datetime, timedelta

import pytest

from mnemotrap.actions import (
    Action,
    Evidence,
    LoginOpened,
    Observation,
    SshArrival,
    SshDeparture,
    Status,
    Verb,
)
from mnemotrap.sessioniser.sessioniser import Session, Sessioniser

START = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
ALICE, BOB = "10.77.0.101", "10.77.0.102"
EVIDENCE = Evidence(fingerprint="e" * 16, line="")


def at(seconds: float) -> datetime:
    return START + timedelta(seconds=seconds)


def attempt(
    second: float, host: str, origin: str, process: int, status: Status = Status.OK
) -> Action:
    return Action(
        time=at(second), verb=Verb.REQUEST_ACCESS, target=f"ssh://user@{host}", status=status,
        host=host, origin=origin, account="user", process=process, rule="r", evidence=EVIDENCE,
    )  # fmt: skip


def command(second: float, host: str, login_session: str) -> Action:
    return Action(
        time=at(second), verb=Verb.OBSERVE, target=f"host://{host}/identity", status=Status.OK,
        host=host, origin=host, account="user", login_session=login_session, rule="r",
        evidence=EVIDENCE,
    )  # fmt: skip


def opened(second: float, host: str, process: int, login_session: str) -> LoginOpened:
    return LoginOpened(time=at(second), host=host, process=process, login_session=login_session)


def departed(second: float, host: str, login_session: str, destination: str) -> SshDeparture:
    return SshDeparture(
        time=at(second), host=host, login_session=login_session, destination=destination
    )


@pytest.fixture
def sessioniser() -> Sessioniser:
    return Sessioniser(frozenset({"jump-01", "web-01"}))


def run(sessioniser: Sessioniser, *items: Observation) -> list[Session]:
    for item in items:
        list(sessioniser.add(item))
    list(sessioniser.flush())
    return sessioniser.sessions


@pytest.mark.parametrize("audit_delay", [-0.002, 0.05])
def test_commands_join_the_login_in_either_order(
    sessioniser: Sessioniser, audit_delay: float
) -> None:
    [session] = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700, Status.DENIED),
        attempt(5, "jump-01", ALICE, 701),
        opened(5 + audit_delay, "jump-01", 701, "1"),
        command(6, "jump-01", "1"),
    )
    assert session.origin == ALICE
    assert len(session.actions) == 3


def test_parallel_attackers_stay_apart_across_hosts(sessioniser: Sessioniser) -> None:
    """Both go from jump-01 to web-01 as the same user at almost the same time."""
    first, second = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0.1, "jump-01", 700, "1"),
        attempt(1, "jump-01", BOB, 701),
        opened(1.1, "jump-01", 701, "2"),
        departed(5.0, "jump-01", "1", "web-01"),
        departed(5.1, "jump-01", "2", "web-01"),
        attempt(5.4, "web-01", "jump-01", 800),
        attempt(5.5, "web-01", "jump-01", 801),
        opened(5.41, "web-01", 800, "7"),
        opened(5.51, "web-01", 801, "8"),
        command(7, "web-01", "8"),
        command(8, "web-01", "7"),
        command(9, "web-01", "7"),
    )
    assert (first.origin, second.origin) == (ALICE, BOB)
    assert [a.login_session for a in first.actions if a.login_session] == ["7", "7"]
    assert [a.login_session for a in second.actions if a.login_session] == ["8"]


def test_arrivals_decide_when_logins_finish_out_of_order(sessioniser: Sessioniser) -> None:
    """Both connect at almost the same time, and the second is done first."""

    def arrived(second: float, process: int) -> SshArrival:
        return SshArrival(time=at(second), host="web-01", process=process, origin="jump-01")

    first, second = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0.1, "jump-01", 700, "1"),
        attempt(1, "jump-01", BOB, 701),
        opened(1.1, "jump-01", 701, "2"),
        departed(5.000, "jump-01", "1", "web-01"),
        arrived(5.001, 800),
        departed(5.010, "jump-01", "2", "web-01"),
        arrived(5.011, 801),
        attempt(5.3, "web-01", "jump-01", 801),
        attempt(5.9, "web-01", "jump-01", 800),
    )
    assert [a.process for a in first.actions] == [700, 800]
    assert [a.process for a in second.actions] == [701, 801]


def test_connections_made_together_are_told_apart_by_account(sessioniser: Sessioniser) -> None:
    """The second to leave arrives first and logs in first."""

    def left(second: float, login_session: str, account: str) -> list[SshDeparture]:
        first = departed(second, "jump-01", login_session, "web-01")
        return [first, first.model_copy(update={"account": account})]

    def arrived(second: float, process: int) -> SshArrival:
        return SshArrival(time=at(second), host="web-01", process=process, origin="jump-01")

    def login(second: float, process: int, account: str) -> Action:
        return attempt(second, "web-01", "jump-01", process).model_copy(update={"account": account})

    first, second = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0.1, "jump-01", 700, "1"),
        attempt(1, "jump-01", BOB, 701),
        opened(1.1, "jump-01", 701, "2"),
        *left(5.000, "1", "deploy01"),
        *left(5.010, "2", "deploy02"),
        arrived(5.030, 801),
        arrived(5.040, 800),
        login(5.3, 801, "deploy02"),
        login(5.9, 800, "deploy01"),
    )
    assert [a.process for a in first.actions] == [700, 800]
    assert [a.process for a in second.actions] == [701, 801]


def test_several_attempts_on_one_connection(sessioniser: Sessioniser) -> None:
    [session] = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0, "jump-01", 700, "1"),
        departed(5, "jump-01", "1", "web-01"),
        attempt(6, "web-01", "jump-01", 800, Status.DENIED),
        attempt(9, "web-01", "jump-01", 800),
    )
    assert len(session.actions) == 3


def test_observations_from_other_hosts_may_arrive_late(sessioniser: Sessioniser) -> None:
    [session] = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0, "jump-01", 700, "1"),
        attempt(5.4, "web-01", "jump-01", 800),
        departed(5, "jump-01", "1", "web-01"),
    )
    assert len(session.actions) == 2


def test_silence_ends_an_address_session_but_not_a_login(sessioniser: Sessioniser) -> None:
    hour = 3600
    first, second = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0, "jump-01", 700, "1"),
        command(hour, "jump-01", "1"),
        attempt(3 * hour, "jump-01", ALICE, 701, Status.DENIED),
    )
    assert [a.verb for a in first.actions] == [Verb.REQUEST_ACCESS, Verb.WAIT, Verb.OBSERVE]
    assert len(second.actions) == 1


def test_command_of_an_unknown_login_opens_a_session(sessioniser: Sessioniser) -> None:
    [session] = run(sessioniser, command(0, "jump-01", "4"), command(1, "jump-01", "4"))
    assert session.origin == "jump-01"


def test_commands_wait_for_a_late_login(sessioniser: Sessioniser) -> None:
    list(sessioniser.add(command(1, "jump-01", "1")))
    list(sessioniser.add(command(2, "jump-01", "1")))
    assert list(sessioniser.tick(at(6))) == []
    assert sessioniser.sessions == []
    [session] = run(sessioniser, attempt(0, "jump-01", ALICE, 700), opened(0, "jump-01", 700, "1"))
    assert session.origin == ALICE
    assert [a.time for a in session.actions] == [at(0), at(1), at(2)]


def test_commands_do_not_wait_forever(sessioniser: Sessioniser) -> None:
    list(sessioniser.add(command(1, "jump-01", "1")))
    assert len(list(sessioniser.tick(at(4)))) == 0
    assert len(list(sessioniser.tick(at(95)))) == 1
    # The session exists now, so a command that arrives later is not held back.
    assert len(list(sessioniser.add(command(30, "jump-01", "1")))) == 1
    assert len(sessioniser.sessions) == 1


def test_login_numbers_begin_again_when_a_host_restarts(sessioniser: Sessioniser) -> None:
    """The login of the second attacker is logged late, after its first command."""
    first, second = run(
        sessioniser,
        attempt(0, "jump-01", ALICE, 700),
        opened(0.1, "jump-01", 700, "1"),
        command(1, "jump-01", "1"),
        opened(600, "jump-01", 700, "1"),
        command(600.1, "jump-01", "1"),
        attempt(600.2, "jump-01", BOB, 700),
        command(601, "jump-01", "1"),
    )
    assert [first.origin, second.origin] == [ALICE, BOB]
    assert [len(first.actions), len(second.actions)] == [2, 3]
