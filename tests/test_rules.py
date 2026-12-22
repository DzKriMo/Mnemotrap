import pytest
from pydantic import ValidationError

from mnemotrap.mapper.rules import Rule, load_command_rules, load_rule_files

ACTION = {"verb": "inspect", "target": "tcp://{host}:22", "status": "ok"}


def test_shipped_rules_load() -> None:
    assert {file.source for file in load_rule_files()} == {
        "sshd",
        "sudo",
        "su",
        "audit",
        "wazuh",
        "mnemotrap-bait",
        "useradd",
        "chpasswd",
    }
    assert load_command_rules().commands


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"action": ACTION, "ignore": "both"},
        {"action": ACTION | {"target": "ssh://{nobody}@{host}"}},
        {"action": ACTION | {"verb": "teleport"}},
        {"action": ACTION, "origin": "lab_host"},
        {"action": ACTION, "comment": "unknown key"},
    ],
)
def test_invalid_rules_are_rejected(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Rule.model_validate({"id": "example", "match": "^text$", **fields})
