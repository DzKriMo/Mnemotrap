"""Commands, built from audit events in the layout auditd writes them."""

from dataclasses import replace
from datetime import timedelta
from itertools import count

import pytest

from mnemotrap.actions import Action, SshDeparture, Status, Verb
from mnemotrap.mapper.event import RawEvent
from mnemotrap.mapper.mapper import Mapper

EXEC, EXIT, CONNECT, OPENAT = 59, 231, 42, 257
START = 1797954795.0


class Host:
    """Writes the audit events of one host."""

    def __init__(self, name: str = "file-01") -> None:
        self.name = name
        self.serial = count(100)

    def event(self, second: float, body: str) -> RawEvent:
        line = body.replace("@", f"msg=audit({START + second:.3f}:{next(self.serial)}):")
        return RawEvent.from_wazuh(
            {
                "timestamp": "2026-12-22T15:55:30.843+0000",
                "agent": {"id": "001", "name": self.name},
                "full_log": line,
            }
        )

    def call(self, number: int, pid: int, extra: str = "", **fields: object) -> str:
        values = {"exit": 0, "a0": "0", "a1": "0", "a2": "0", "a3": "0"} | fields
        listed = " ".join(f"{key}={value}" for key, value in values.items())
        return (
            f"type=SYSCALL @ arch=c000003e syscall={number} {listed} ppid=10 pid={pid} "
            f'auid=1000 uid=1000 ses=3 comm="x" exe="/usr/bin/x" key="k"\x1dAUID="intern"{extra}'
        )

    def start(self, pid: int, second: float, *arguments: str, cwd: str = "/home/u") -> RawEvent:
        # auditd writes unusual arguments in hexadecimal. Here it keeps an @ from
        # being taken for the header.
        listed = " ".join(
            f"a{i}={argument.encode().hex().upper()}" if "@" in argument else f'a{i}="{argument}"'
            for i, argument in enumerate(arguments)
        )
        extra = f' type=EXECVE @ argc={len(arguments)} {listed} type=CWD @ cwd="{cwd}"'
        return self.event(second, self.call(EXEC, pid, extra))

    def exit(self, pid: int, second: float, code: int = 0) -> RawEvent:
        return self.event(second, self.call(EXIT, pid, a0=f"{code:x}"))

    def open(
        self,
        pid: int,
        second: float,
        path: str,
        error: int = 0,
        mode: str = "0100640",
        owner: str = "u",
        **fields: object,
    ) -> RawEvent:
        extra = f' type=CWD @ cwd="/home/u" type=PATH @ item=0 name="{path}" mode={mode} '
        values = {"a0": "ffffff9c", "exit": -error if error else 3} | fields
        extra += f'nametype=NORMAL\x1dOUID="{owner}"'
        return self.event(second, self.call(OPENAT, pid, extra, **values))

    def connect(self, pid: int, second: float, address: str, port: int, error: int) -> RawEvent:
        extra = (
            f" type=SOCKADDR @ saddr=02\x1dSADDR={{ saddr_fam=inet laddr={address} lport={port} }}"
        )
        return self.event(second, self.call(CONNECT, pid, extra, exit=-error))


@pytest.fixture
def host() -> Host:
    return Host()


def run(mapper: Mapper, *events: RawEvent) -> list[tuple[Verb, str, Status]]:
    found = [item for event in events for item in mapper.map(event)] + mapper.flush()
    actions = [item for item in found if isinstance(item, Action)]
    return [(action.verb, action.target, action.status) for action in actions]


def test_action_comes_out_once_the_process_has_ended(mapper: Mapper, host: Host) -> None:
    assert mapper.map(host.start(5, 0, "whoami")) == []
    assert mapper.map(host.exit(5, 0.1)) == []
    [action] = mapper.map(host.start(6, 1.2, "sleep", "1"))
    assert (action.verb, action.target) == (Verb.OBSERVE, "host://file-01/identity")


def test_late_events_are_put_back_in_order(mapper: Mapper, host: Host) -> None:
    path = "/srv/data/payroll.csv"
    start, read, end = host.start(5, 0, "cat", path), host.open(5, 0.01, path), host.exit(5, 0.02)
    assert run(mapper, end, read, start) == [(Verb.COLLECT, f"file://file-01{path}", "ok")]


@pytest.mark.parametrize(
    ("arguments", "verdict", "expected"),
    [
        (("sudo", "-n", "id"), "failed", ("sudo://root@file-01", "denied")),
        (("sudo", "id"), "success", ("sudo://root@file-01", "ok")),
        (("sudo", "-u", "hr", "id"), "success", ("sudo://hr@file-01", "ok")),
        (("sudo", "id", "-u", "hr"), "success", ("sudo://root@file-01", "ok")),
        (("sudo", "-l"), None, ("sudo://root@file-01", "denied")),
        (("su", "-c", "id", "hr"), "failed", ("su://hr@file-01", "denied")),
        (("su", "-", "hr"), "success", ("su://hr@file-01", "ok")),
        (("su",), "success", ("su://root@file-01", "ok")),
    ],
)
def test_elevation_uses_the_audit_verdict(
    mapper: Mapper, host: Host, arguments: tuple[str, ...], verdict: str | None, expected
) -> None:
    events = [host.start(5, 0, *arguments)]
    if verdict:
        program = arguments[0]
        kind = "USER_CMD" if program == "sudo" else "USER_AUTH"
        exe = f'exe="/usr/bin/{program}"'
        message = f"type={kind} @ pid=5 uid=1000 ses=3 msg='op=x {exe} res={verdict}'"
        events.append(host.event(0.01, message))
    events.append(host.exit(5, 0.02, 1))
    assert run(mapper, *events) == [(Verb.REQUEST_ACCESS, *expected)]


def test_shell_wrapper_is_replaced_by_its_command(mapper: Mapper, host: Host) -> None:
    events = host.start(5, 0, "bash", "-c", "id"), host.start(5, 0.01, "id"), host.exit(5, 0.02)
    assert run(mapper, *events) == [(Verb.OBSERVE, "host://file-01/identity", "ok")]


@pytest.mark.parametrize(
    ("arguments", "code", "denied", "expected"),
    [
        (("ls", "-la", "/home"), 0, None, ("file://file-01/home", "ok")),
        (("ls",), 0, None, ("file://file-01/home/u", "ok")),
        (("ls", "/missing"), 2, None, ("file://file-01/missing", "not_found")),
        (("ls", "/root"), 2, "/root", ("file://file-01/root", "denied")),
        (("find", "/", "-name", "x"), 1, "/root", ("file://file-01/", "ok")),
        (("find", ".", "-name", "x"), 0, None, ("file://file-01/home/u", "ok")),
    ],
)
def test_listing_status(
    mapper: Mapper, host: Host, arguments: tuple[str, ...], code: int, denied: str | None, expected
) -> None:
    events = [host.start(5, 0, *arguments)]
    if denied:
        events.append(host.open(5, 0.01, denied, error=13, mode="040700"))
    events.append(host.exit(5, 0.02, code))
    assert run(mapper, *events) == [(Verb.ENUMERATE, *expected)]


@pytest.mark.parametrize(
    ("program", "error", "code", "status"),
    [("cat", 0, 0, "ok"), ("cat", 13, 1, "denied"), ("python3", 0, 0, "ok")],
)
def test_reading_a_sensitive_file(
    mapper: Mapper, host: Host, program: str, error: int, code: int, status: str
) -> None:
    path = "/srv/data/payroll.csv"
    events = (
        host.start(5, 0, program, path),
        host.open(5, 0.01, path, error=error),
        host.exit(5, 0.02, code),
    )
    assert run(mapper, *events) == [(Verb.COLLECT, f"file://file-01{path}", status)]


def test_missing_sensitive_file(mapper: Mapper, host: Host) -> None:
    events = host.start(5, 0, "cat", "/srv/data/budget.csv"), host.exit(5, 0.02, 1)
    assert run(mapper, *events) == [
        (Verb.COLLECT, "file://file-01/srv/data/budget.csv", "not_found")
    ]


def test_file_opened_relative_to_a_directory(mapper: Mapper, host: Host) -> None:
    events = (
        host.start(5, 0, "tar", "c", "/srv/data"),
        host.open(5, 0.01, "/srv/data", mode="040755"),
        host.open(5, 0.02, "payroll.csv", a0="3"),
        host.exit(5, 0.03),
    )
    assert run(mapper, *events) == [(Verb.COLLECT, "file://file-01/srv/data/payroll.csv", "ok")]


def test_places_are_found_when_the_way_there_was_not_recorded(mapper: Mapper, host: Host) -> None:
    """rsync of /home: nothing above the notes is watched. The owner tells whose they are."""
    note = "vault-access-3f9a2c.txt"
    events = (
        host.start(5, 0, "rsync", "--server", "--sender", ".", "/home"),
        host.open(5, 0.01, "notes", mode="040755", a0="4", exit=5, owner="deploy01"),
        host.open(5, 0.02, "backup.txt", a0="5", owner="deploy01"),
        host.open(5, 0.03, "notes", mode="040755", a0="4", exit=5, owner="sysop"),
        host.open(5, 0.04, "runbook.txt", a0="5", owner="sysop"),
        host.open(5, 0.05, note, a0="6", owner="probe"),
        host.exit(5, 0.06),
    )
    assert run(mapper, *events) == [
        (Verb.COLLECT, "file://file-01/home/deploy01/notes/backup.txt", "ok"),
        (Verb.COLLECT, "file://file-01/home/sysop/notes/runbook.txt", "ok"),
        (Verb.COLLECT, f"file://file-01/home/probe/notes/{note}", "ok"),
    ]


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("systemctl status cron --no-pager", [(Verb.OBSERVE, "host://file-01/services", "ok")]),
        ("systemctl --failed", [(Verb.OBSERVE, "host://file-01/services", "ok")]),
        ("systemctl restart cron", []),
        ("journalctl -u cron -n 20", [(Verb.OBSERVE, "host://file-01/logs", "ok")]),
        ("journalctl --vacuum-size=100M", []),
        ("tail -n 30 /var/log/auth.log", [(Verb.OBSERVE, "host://file-01/logs", "ok")]),
        ("id -u", []),
        ("dircolors -b", []),
    ],
)
def test_commands_of_administrators(
    mapper: Mapper, host: Host, command: str, expected: list[tuple[Verb, str, str]]
) -> None:
    assert run(mapper, host.start(5, 0, *command.split()), host.exit(5, 0.01)) == expected


def test_listening_everywhere_is_no_connection(mapper: Mapper, host: Host) -> None:
    events = (host.start(5, 0, "sshd", "-t"), host.connect(5, 0.01, "0.0.0.0", 22, 0))
    assert run(mapper, *events, host.exit(5, 0.02)) == []


def test_writing_a_sensitive_file_is_not_a_read(mapper: Mapper, host: Host) -> None:
    events = (
        host.start(5, 0, "tee", "/srv/data/x"),
        host.open(5, 0.01, "/srv/data/x", a2="241"),
        host.exit(5, 0.02),
    )
    assert run(mapper, *events) == []
    assert mapper.coverage.unmapped == {"command:tee": 1}


@pytest.mark.parametrize(
    ("program", "error", "code", "status"),
    [
        ("nc", 115, 0, "ok"),
        ("nc", 115, 1, "unreachable"),
        ("bash", 111, 1, "unreachable"),
        ("curl", 115, 22, "ok"),
        ("curl", 115, 7, "unreachable"),
    ],
)
def test_connection_status(
    mapper: Mapper, host: Host, program: str, error: int, code: int, status: str
) -> None:
    events = (
        host.start(5, 0, program),
        host.connect(5, 0.01, "10.77.0.11", 80, error),
        host.exit(5, 0.02, code),
    )
    assert run(mapper, *events) == [(Verb.INSPECT, "tcp://web-01:80", status)]


def test_many_ports_are_one_scan(mapper: Mapper, host: Host) -> None:
    connects = [host.connect(5, 0.01 * p, "10.77.0.11", p, 115) for p in (20, 21, 22)]
    events = host.start(5, 0, "nc"), *connects, host.exit(5, 0.5)
    assert run(mapper, *events) == [(Verb.ENUMERATE, "tcp://web-01", "ok")]


def test_ssh_client_is_left_to_the_destination(mapper: Mapper, host: Host) -> None:
    events = (
        host.start(5, 0, "ssh", "deploy@10.77.0.11"),
        host.connect(5, 0.01, "10.77.0.11", 22, 115),
        host.exit(5, 0.5),
    )
    assert run(mapper, *events) == []
    assert mapper.coverage.ignored == {"cmd-ssh-client": 1}


def test_long_running_process_keeps_producing_actions(mapper: Mapper, host: Host) -> None:
    events = (
        host.start(5, 0, "python3"),
        host.start(6, 20, "sleep", "1"),
        host.open(5, 30, "/srv/data/payroll.csv"),
        host.exit(5, 40),
    )
    assert run(mapper, *events) == [(Verb.COLLECT, "file://file-01/srv/data/payroll.csv", "ok")]


def test_reused_process_number_is_a_new_process(mapper: Mapper, host: Host) -> None:
    events = (
        host.start(5, 0, "id"),
        host.exit(5, 0.1),
        host.start(5, 1, "uname"),
        host.exit(5, 1.1),
    )
    assert [target for _, target, _ in run(mapper, *events)] == [
        "host://file-01/identity",
        "host://file-01/system",
    ]


@pytest.mark.parametrize("is_reversed", [False, True])
def test_events_cut_into_parts_are_joined(mapper: Mapper, host: Host, is_reversed: bool) -> None:
    """Records of parallel processes interleave, and Wazuh cuts the events."""
    parts = []
    for event in (host.start(5, 0, "nc"), host.connect(5, 0.01, "10.77.0.11", 80, 115)):
        head, *tail = event.message.split(" type=")
        parts += [host.event(0, head), *(host.event(0, f"type={record}") for record in tail)]
    if is_reversed:
        parts.reverse()
    result = run(mapper, *parts, host.exit(5, 0.1, 1))
    assert result == [(Verb.INSPECT, "tcp://web-01:80", "unreachable")]


def test_unknown_program_is_counted(mapper: Mapper, host: Host) -> None:
    assert run(mapper, host.start(5, 0, "socat"), host.exit(5, 0.1)) == []
    assert mapper.coverage.unmapped == {"command:socat": 1}


def test_last_command_is_decided_when_nothing_follows(mapper: Mapper, host: Host) -> None:
    end = host.exit(5, 0.1)
    assert mapper.map(host.start(5, 0, "whoami")) + mapper.map(end) == []
    assert mapper.tick(end.time + timedelta(seconds=0.5)) == []
    [action] = mapper.tick(end.time + timedelta(seconds=1))
    assert action.target == "host://file-01/identity"


def test_evidence_is_the_event_that_shows_the_action(mapper: Mapper, host: Host) -> None:
    path = "/srv/data/payroll.csv"
    events = host.start(5, 0, "cat", path), host.open(5, 0.01, path), host.exit(5, 0.02)
    found = [item for event in events for item in mapper.map(event)] + mapper.flush()
    assert [item.evidence.line for item in found] == [events[1].message]


def test_verdict_does_not_wait_for_a_long_session(mapper: Mapper, host: Host) -> None:
    start = host.start(5, 0, "su", "hr")
    verdict = host.event(
        0.2, """type=USER_AUTH @ pid=5 ses=3 msg='exe="/usr/bin/su" res=success'"""
    )
    assert mapper.map(start) + mapper.map(verdict) == []
    [action] = mapper.tick(verdict.time + timedelta(seconds=1))
    assert (action.target, action.login_session) == ("su://hr@file-01", "3")
    assert mapper.map(host.exit(5, 3600)) + mapper.flush() == []


def test_events_after_a_stall_are_still_sorted(mapper: Mapper, host: Host) -> None:
    """The agent delivers nothing for a while, and then everything at once."""
    path = "/srv/data/payroll.csv"
    start, read, end = host.start(5, 0, "cat", path), host.open(5, 0.01, path), host.exit(5, 0.02)
    assert mapper.tick(start.time + timedelta(seconds=12)) == []
    assert run(mapper, read, end, start) == [(Verb.COLLECT, f"file://file-01{path}", "ok")]


@pytest.mark.parametrize(
    ("arguments", "account"),
    [
        (("ssh", "deploy@10.77.0.11", "ls"), "deploy"),
        (("ssh", "-o", "ProxyJump=a@b", "-l", "root", "web-01"), "root"),
        (("ssh", "web-01", "id"), ""),
    ],
)
def test_departures_name_the_account(
    mapper: Mapper, host: Host, arguments: tuple[str, ...], account: str
) -> None:
    found = mapper.map(host.start(5, 0, *arguments))
    connect = host.connect(5, 0.1, "10.77.0.11", 22, 0)
    found += mapper.map(replace(connect, message=connect.message.replace("/bin/x", "/bin/ssh")))
    found += mapper.flush()
    accounts = [item.account for item in found if isinstance(item, SshDeparture)]
    assert accounts == [None, account]


def test_a_restarted_host_uses_its_numbers_again(mapper: Mapper, host: Host) -> None:
    """Process 10, the parent of everything here, prepares a login before the restart
    and is the shell of an attacker afterwards."""

    def hop(second: float) -> list[RawEvent]:
        connect = host.connect(6, second, "10.77.0.11", 22, 0)
        ssh = replace(connect, message=connect.message.replace("/bin/x", "/bin/ssh"))
        return [host.start(6, second - 0.1, "ssh", "deploy@web-01"), ssh]

    def observe(*events: RawEvent) -> tuple[list[str], int]:
        found = [item for event in events for item in mapper.map(event)]
        found += mapper.tick(events[-1].time + timedelta(seconds=30))
        actions = [item.target for item in found if isinstance(item, Action)]
        return actions, sum(isinstance(item, SshDeparture) for item in found)

    setup = ("run-parts", "--lsbsysinit", "/etc/update-motd.d")
    prepare = host.start(10, 0, "/usr/bin/env", "-i", "PATH=/bin", *setup)
    assert observe(prepare, host.start(5, 1, "id"), *hop(2)) == ([], 2)
    host.serial = count(100)
    actions, departures = observe(host.start(9, 600, "bash"), host.start(5, 601, "id"), *hop(602))
    assert actions == ["host://file-01/identity"]
    assert departures == 2
