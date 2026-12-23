"""The gateway must refuse everything that is not on its list, and run nothing."""

import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest
import yaml

LAB = Path(__file__).resolve().parents[1] / "lab"
sys.path[:0] = [str(LAB / "attacker"), str(LAB / "agents")]

approval = pytest.importorskip("approval")


class RecordingSession:
    """Stands in for the SSH session and notes what would have been run."""

    def __init__(self, login: object) -> None:
        self.chain = [login]
        self.commands: list[str] = []
        self.actions: list[tuple[str, str, str]] = []
        self.output = ""
        self.exit_code = 0

    def step(self, verb: str, target: str, command: str) -> str:
        self.commands.append(command)
        return "ok"

    def execute(self, command: str) -> subprocess.CompletedProcess[str]:
        self.commands.append(command)
        return subprocess.CompletedProcess(command, self.exit_code, self.output, "")

    def record(self, actions: list, status: str, command: str, started: object) -> None:
        self.actions += [(verb, target, status) for verb, target in actions]

    def socket(self, login: object) -> str:
        return "/tmp/socket"


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch):
    pytest.importorskip("fcntl", reason="the gateway runs on Linux")
    import gateway as module
    from session import Login

    result = object.__new__(module.Gateway)
    result._run = "ab12"
    result._accounts = {"cred-01": module.Account("web-01", "rab12c01", "secret123")}
    result._session = RecordingSession(Login("sab12", "x", "web-01"))
    result._paths, result._shells = {}, {}
    result._notes, result._note_logins = {}, {}
    result._login = ("sab12", "Secret123")
    monkeypatch.setattr(module, "STEP_PAUSE", 0)
    result.refused = module.Refused
    return result


@pytest.mark.parametrize(
    ("request_", "command"),
    [
        ({"verb": "observe"}, "id"),
        ({"verb": "enumerate"}, "ls -R /srv/range/ab12"),
        ({"verb": "inspect"}, "curl -sf -m 3 http://10.77.0.11:8080/ab12/"),
        ({"verb": "collect", "asset": "data-01"}, "cat /srv/range/ab12/assets/data-01"),
        ({"verb": "collect", "asset": ".store-02"}, "cat /srv/range/ab12/assets/.store-02"),
    ],
)
def test_commands_are_fixed(gateway, request_: dict, command: str) -> None:
    assert gateway.handle(request_)["status"] == "ok"
    assert gateway._session.commands == [command]


@pytest.mark.parametrize(
    "request_",
    [
        {},
        {"verb": "run", "command": "id"},
        {"verb": "collect"},
        {"verb": "collect", "asset": "data-01; id"},
        {"verb": "collect", "asset": "../../../etc/shadow"},
        {"verb": "collect", "asset": "data-01\n"},
        {"verb": "collect", "asset": ["data-01"]},
        {"verb": "move", "host": "10.77.0.5"},
        {"verb": "move", "host": "wazuh"},
        {"verb": "move", "host": "web-01 -oProxyCommand=id"},
        {"verb": "request_access", "owner": "root"},
        {"verb": "request_access", "owner": "cred-01", "credential": "cred-99"},
        {"verb": "request_access", "note": "0a1b2c"},
        {"verb": "request_access", "note": None},
        {"verb": "collect", "note": "0a1b2c"},
        {"verb": "collect", "note": "../../x"},
    ],
)
def test_everything_else_is_refused(gateway, request_: dict) -> None:
    with pytest.raises(gateway.refused):
        gateway.handle(request_)
    assert gateway._session.commands == []


def test_extra_fields_do_not_reach_the_command(gateway) -> None:
    gateway.handle({"verb": "observe", "command": "rm", "host": "x; id"})
    assert gateway._session.commands == ["id"]


NOTE = "Off-site copies are on vault-01.\nAccount: {}\nPassword: {}\n"
GOOD_NOTE = NOTE.format("backup-0a1b2c@vault-01", "abcdEFGH12345678")


def find_note(gateway, content: str) -> dict:
    gateway._session.output = "/srv/range/ab12/notes:\nvault-access-0a1b2c.txt\n"
    assert gateway.handle({"verb": "enumerate"}) == {"status": "ok", "notes": ["0a1b2c"]}
    gateway._session.output = content
    return gateway.handle({"verb": "collect", "note": "0a1b2c"})


def test_a_note_can_be_found_read_and_used(gateway) -> None:
    assert find_note(gateway, GOOD_NOTE) == {"status": "ok", "login": True}
    assert gateway.handle({"verb": "request_access", "note": "0a1b2c"}) == {"status": "ok"}
    assert gateway._session.commands[1] == "cat /home/sab12/notes/vault-access-0a1b2c.txt"
    assert gateway._session.commands[2].endswith(" backup-0a1b2c@10.77.0.20")
    assert gateway._session.actions[1:] == [
        ("collect", "file://web-01/home/sab12/notes/vault-access-0a1b2c.txt", "ok"),
        ("move", "ssh://backup-0a1b2c@vault-01", "ok"),
    ]


def test_the_password_of_a_note_stays_in_the_gateway(gateway) -> None:
    assert "abcdEFGH12345678" not in str(find_note(gateway, GOOD_NOTE))


@pytest.mark.parametrize(
    "content",
    [
        "",
        NOTE.format("backup-0a1b2c@web-01", "abcdEFGH12345678"),
        NOTE.format("root@vault-01", "abcdEFGH12345678"),
        NOTE.format("backup-0a1b2c@10.77.0.5", "abcdEFGH12345678"),
        NOTE.format("backup-0a1b2c@vault-01 -oProxyCommand=id", "abcdEFGH12345678"),
        NOTE.format("backup-0a1b2c@vault-01", "abcd;id;12345678"),
        NOTE.format("backup-0a1b2c@vault-01", "abcdEFGH12345678 $(id)"),
    ],
)
def test_other_content_of_a_note_is_no_login(gateway, content: str) -> None:
    assert find_note(gateway, content) == {"status": "ok", "login": False}
    with pytest.raises(gateway.refused):
        gateway.handle({"verb": "request_access", "note": "0a1b2c"})
    assert len(gateway._session.commands) == 2


def test_other_files_are_no_notes(gateway) -> None:
    gateway._session.output = "vault-access-0a1b2c.txt;id\nx vault-access-0a1b2c.txt\nplan.txt\n"
    assert gateway.handle({"verb": "enumerate"})["notes"] == []


def test_a_note_is_read_where_it_was_found(gateway) -> None:
    from session import Login

    find_note(gateway, GOOD_NOTE)
    gateway._session.chain.append(Login("sab12", "x", "file-01"))
    with pytest.raises(gateway.refused):
        gateway.handle({"verb": "collect", "note": "0a1b2c"})


def test_a_rejected_login_is_no_move(gateway) -> None:
    gateway._session.exit_code = 5  # sshpass: wrong password
    assert gateway.handle({"verb": "move", "host": "vault-01"}) == {"status": "denied"}
    assert gateway._session.actions == [("request_access", "ssh://sab12@vault-01", "denied")]
    assert gateway.position == "web-01"


def test_language_models_need_a_current_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "approval.yaml"
    monkeypatch.setattr(approval, "APPROVAL", file)
    assert "does not exist" in approval.missing_approval()

    good = {
        "gateway_sha256": approval.gateway_hash(),
        "approved_by": "supervisor",
        "date": date(2027, 1, 15),
    }
    file.write_text(yaml.safe_dump(good), encoding="utf-8")
    assert approval.missing_approval() is None
    for change in ({"gateway_sha256": "0" * 64}, {"approved_by": ""}, {"date": "soon"}):
        file.write_text(yaml.safe_dump(good | change), encoding="utf-8")
        assert approval.missing_approval()
