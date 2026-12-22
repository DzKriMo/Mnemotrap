from datetime import UTC, datetime

from mnemotrap.mapper.event import RawEvent

AGENT = {"id": "001", "name": "jump-01"}


def test_audit_event_uses_the_kernel_time_and_key() -> None:
    event = RawEvent.from_wazuh(
        {
            "timestamp": "2026-12-22T15:55:30.843+0000",
            "agent": AGENT,
            "full_log": 'type=SYSCALL msg=audit(1797954928.752:33): syscall=42 key="mt_connect"',
        }
    )
    assert event.source == "audit"
    assert event.kind == "audit:SYSCALL:mt_connect"
    assert event.time == datetime.fromtimestamp(1797954928.752, UTC)


def test_host_time_is_preferred_over_receipt_time() -> None:
    record = {
        "timestamp": "2026-12-22T15:55:32.842+0000",
        "agent": AGENT,
        "full_log": "2026-12-22T15:55:30.983897+00:00 jump-01 sshd[1]: text",
        "predecoder": {"program_name": "sshd", "timestamp": "2026-12-22T15:55:30.983897+00:00"},
    }
    assert RawEvent.from_wazuh(record).time.second == 30


def test_traditional_syslog_time_falls_back_to_receipt_time() -> None:
    record = {
        "timestamp": "2026-12-22T15:55:32.842+0000",
        "agent": AGENT,
        "full_log": "Dec 22 15:55:30 jump-01 sshd[1]: text",
        "predecoder": {"program_name": "sshd", "timestamp": "Dec 22 15:55:30"},
    }
    event = RawEvent.from_wazuh(record)
    assert event.time.second == 32
    assert event.message == "text"
