"""SSH rules on raw lines. Lines are from lab recordings unless marked."""

import pytest

from mnemotrap.actions import Status, Verb
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.mapper import Mapper

OUTSIDE = "10.77.0.100"
JUMP_HOST = "10.77.0.13"


def sshd(message: str, host: str = "web-01") -> RawEvent:
    stamp = "2026-12-22T15:55:30.983897+00:00"
    return RawEvent.from_wazuh(
        {
            "timestamp": "2026-12-22T15:55:32.842+0000",
            "agent": {"id": "001", "name": host},
            "full_log": f"{stamp} {host} sshd[692]: {message}",
            "predecoder": {"program_name": "sshd", "timestamp": stamp},
        }
    )


@pytest.mark.parametrize(
    ("message", "verb", "target", "status"),
    [
        (
            f"Failed password for root from {OUTSIDE} port 59762 ssh2",
            Verb.REQUEST_ACCESS,
            "ssh://root@web-01",
            Status.DENIED,
        ),
        (
            f"Failed password for invalid user admin from {OUTSIDE} port 38854 ssh2",
            Verb.REQUEST_ACCESS,
            "ssh://admin@web-01",
            Status.DENIED,
        ),
        (
            f"Accepted password for intern from {OUTSIDE} port 58644 ssh2",
            Verb.REQUEST_ACCESS,
            "ssh://intern@web-01",
            Status.OK,
        ),
        (
            f"Accepted password for deploy from {JUMP_HOST} port 40850 ssh2",
            Verb.MOVE,
            "ssh://deploy@web-01",
            Status.OK,
        ),
        (
            f"Failed password for deploy from {JUMP_HOST} port 54430 ssh2",
            Verb.REQUEST_ACCESS,
            "ssh://deploy@web-01",
            Status.DENIED,
        ),
        (
            f"Connection closed by {OUTSIDE} port 35546",
            Verb.INSPECT,
            "tcp://web-01:22",
            Status.OK,
        ),
        # Not recorded: format from the OpenSSH source, for key logins.
        (
            f"Accepted publickey for deploy from {OUTSIDE} port 4022 ssh2: ED25519 SHA256:abc",
            Verb.REQUEST_ACCESS,
            "ssh://deploy@web-01",
            Status.OK,
        ),
    ],
)
def test_verdict_lines_become_actions(
    mapper: Mapper, message: str, verb: Verb, target: str, status: Status
) -> None:
    [action] = mapper.map(sshd(message))
    assert (action.verb, action.target, action.status) == (verb, target, status)


@pytest.mark.parametrize(
    "message",
    [
        f"Invalid user admin from {OUTSIDE} port 38854",
        "pam_unix(sshd:auth): check pass; user unknown",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
        f"rhost={OUTSIDE}  user=root",
        f"Connection closed by authenticating user root {OUTSIDE} port 59762 [preauth]",
        f"Connection closed by invalid user admin {OUTSIDE} port 33352 [preauth]",
        "error: kex_exchange_identification: Connection closed by remote host",
        "pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)",
    ],
)
def test_lines_that_repeat_an_attempt_are_ignored(mapper: Mapper, message: str) -> None:
    assert mapper.map(sshd(message)) == []
    assert mapper.coverage.ignored.total() == 1
    assert mapper.coverage.unmapped.total() == 0


@pytest.mark.parametrize(
    "message",
    [
        "Connection closed by {} port 40112 [preauth]",
        "Unable to negotiate with {} port 40112: no matching host key type found. "
        "Their offer: ssh-dss [preauth]",
        "banner exchange: Connection from {} port 40112: could not read protocol version",
    ],
)
def test_a_connection_without_a_login_is_one_probe(mapper: Mapper, message: str) -> None:
    [action] = mapper.map(sshd(message.format(OUTSIDE)))
    assert (action.verb, action.target, action.status) == (
        Verb.INSPECT,
        "tcp://web-01:22",
        Status.OK,
    )
    assert mapper.map(sshd(message.format(JUMP_HOST))) == [], "reported by the host it came from"


def test_origin_is_named_for_known_hosts(mapper: Mapper) -> None:
    [inside] = mapper.map(sshd(f"Accepted password for deploy from {JUMP_HOST} port 1 ssh2"))
    [outside] = mapper.map(sshd(f"Accepted password for deploy from {OUTSIDE} port 1 ssh2"))
    assert (inside.origin, outside.origin) == ("jump-01", OUTSIDE)


def test_user_name_cannot_forge_the_source_address(mapper: Mapper) -> None:
    forged = f"root from {JUMP_HOST} port 22 ssh2"
    line = f"Failed password for invalid user {forged} from {OUTSIDE} port 4022 ssh2"
    [action] = mapper.map(sshd(line))
    assert action.origin == OUTSIDE
    assert action.account == forged
    assert action.target == "ssh://root%20from%2010.77.0.13%20port%2022%20ssh2@web-01"


def test_repeated_message_counts_every_attempt(mapper: Mapper) -> None:
    line = f"message repeated 3 times: [ Failed password for root from {OUTSIDE} port 5 ssh2]"
    assert len(mapper.map(sshd(line))) == 3


def test_unknown_line_is_counted_not_guessed(mapper: Mapper) -> None:
    assert mapper.map(sshd("something new")) == []
    assert mapper.coverage.unmapped == {"syslog:sshd": 1}
