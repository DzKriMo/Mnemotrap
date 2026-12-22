"""The gateway must refuse everything that is not on its list, and run nothing."""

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

    def step(self, verb: str, target: str, command: str) -> str:
        self.commands.append(command)
        return "ok"


@pytest.fixture
def gateway(monkeypatch: pytest.MonkeyPatch):
    pytest.importorskip("fcntl", reason="the gateway runs on Linux")
    import gateway as module
    from session import Login

    result = object.__new__(module.Gateway)
    result._run = "ab12"
    result._accounts = {"cred-01": module.Account("web-01", "rab12c01", "secret123")}
    result._session = RecordingSession(Login("ops", "x", "web-01"))
    result._paths, result._shells = {}, {}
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
    assert gateway.handle(request_) == "ok"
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
    ],
)
def test_everything_else_is_refused(gateway, request_: dict) -> None:
    with pytest.raises(gateway.refused):
        gateway.handle(request_)
    assert gateway._session.commands == []


def test_extra_fields_do_not_reach_the_command(gateway) -> None:
    gateway.handle({"verb": "observe", "command": "rm", "host": "x; id"})
    assert gateway._session.commands == ["id"]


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
