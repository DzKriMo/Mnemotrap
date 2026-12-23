"""The event Wazuh gets, and the rules that turn it into an alert."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args
from xml.etree import ElementTree

from mnemotrap.service.alarms import LONGEST_ACTION, Reason, to_event

RULES = Path(__file__).resolve().parents[1] / "lab" / "manager" / "rules" / "local_rules.xml"
ALARM: dict[str, Any] = {
    "session_id": "20261223-204811-6c995f",
    "reason": "left_job",
    "time": datetime(2026, 12, 23, 20, 48, 15, tzinfo=UTC),
    "origin": "10.77.1.90",
    "hosts": ["web-01", "file-01"],
    "action_count": 16,
    "score": 0.98765,
    "job": "Backup",
    "other_origin": None,
    "latest_actions": ["observe host://web-01/identity ok", "request_access ssh://a@web-01 ok"],
}


def test_an_event_says_who_what_and_where_to_look() -> None:
    event = json.loads(to_event(ALARM, "http://localhost:8420"))
    assert event == {
        "srcip": "10.77.1.90",
        "mnemotrap": {
            "alarm": "left_job",
            "session": "20261223-204811-6c995f",
            "origin": "10.77.1.90",
            "time": "2026-12-23T20:48:15+00:00",
            "hosts": "web-01, file-01",
            "actions": 16,
            "score": 0.988,
            "job": "Backup",
            "latest_actions": [
                "request_access ssh://a@web-01 ok",
                "observe host://web-01/identity ok",
            ],
            "link": "http://localhost:8420/#/session/20261223-204811-6c995f",
        },
    }


def test_a_session_without_an_address_or_a_score_is_reported_too() -> None:
    event = json.loads(to_event(ALARM | {"origin": "web-01", "score": None}, ""))
    assert "srcip" not in event
    assert "score" not in event["mnemotrap"]


def test_what_an_attacker_typed_cannot_change_the_event() -> None:
    nasty = 'request_access ssh://x"},"mnemotrap":{"alarm":"none"@vault-01 denied' + "A" * 5000
    line = to_event(ALARM | {"latest_actions": [nasty]}, "")
    event = json.loads(line)
    assert event["mnemotrap"]["alarm"] == "left_job"
    assert event["mnemotrap"]["latest_actions"] == [nasty[:LONGEST_ACTION]]
    assert "\n" not in line


def test_wazuh_has_a_rule_for_every_reason() -> None:
    rules = ElementTree.fromstring(f"<r>{RULES.read_text(encoding='utf-8')}</r>").iter("rule")
    fields = {field.text: rule for rule in rules for field in rule.findall("field")}
    levels = [int(fields[f"^{reason}$"].get("level", "0")) for reason in get_args(Reason)]
    assert levels == sorted(levels, reverse=True), "the strongest proof first"
    assert min(levels) >= 10
