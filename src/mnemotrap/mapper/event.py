"""Raw Wazuh archive events, reduced to what the mapping rules need."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from mnemotrap.actions import Evidence

SYSLOG_HEADER = re.compile(
    r"^(?:\d{4}-\S+|\w{3} [ \d]\d [\d:]{8}) \S+ [^\s:\[]+(?:\[(?P<process>\d+)\])?: "
)
SYSLOG_REPEAT = re.compile(r"^message repeated (\d+) times: \[ ?(.*)\]$")
AUDIT_HEADER = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):\d+\):")
AUDIT_KEY = re.compile(r'\bkey="([^"]+)"')


@dataclass(frozen=True)
class RawEvent:
    host: str
    source: str
    """Program name for syslog events, `audit` for auditd records."""
    kind: str
    """Coarse event type, used to group unmapped events."""
    message: str
    time: datetime
    received: datetime
    """When the Wazuh manager got the event."""
    evidence: Evidence
    process: int | None = None
    repeat: int = 1

    @classmethod
    def from_wazuh(cls, record: dict[str, Any]) -> RawEvent:
        host = record["agent"]["name"]
        line = record["full_log"]
        # Wazuh ids are not unique: events read in the same batch share one.
        fingerprint = hashlib.sha256(f"{host}\n{line}".encode()).hexdigest()[:16]
        evidence = Evidence(fingerprint=fingerprint, line=line)

        if audit := AUDIT_HEADER.match(line):
            record_type, seconds = audit.groups()
            key = AUDIT_KEY.search(line)
            return cls(
                host=host,
                source="audit",
                kind=f"audit:{record_type}" + (f":{key[1]}" if key else ""),
                message=line,
                time=datetime.fromtimestamp(float(seconds), UTC),
                received=datetime.fromisoformat(record["timestamp"]),
                evidence=evidence,
            )

        header = record.get("predecoder", {})
        source = header.get("program_name", "unknown")
        if line.startswith("ossec: "):
            source = "wazuh"
        prefix = SYSLOG_HEADER.match(line)
        message = line[prefix.end() :] if prefix else line
        repeat = 1
        if repeated := SYSLOG_REPEAT.match(message):
            repeat, message = int(repeated[1]), repeated[2]
        return cls(
            host=host,
            source=source,
            kind=f"syslog:{source}",
            message=message,
            time=_syslog_time(header.get("timestamp"), record["timestamp"]),
            received=datetime.fromisoformat(record["timestamp"]),
            evidence=evidence,
            process=int(prefix["process"]) if prefix and prefix["process"] else None,
            repeat=repeat,
        )


def _syslog_time(logged: str | None, received: str) -> datetime:
    """Time written by the host, or the manager's receipt time as a fallback.

    Receipt time lags by a second or more, which is enough to reorder actions.
    Traditional syslog stamps have no year or zone and are not used.
    """
    if logged:
        try:
            time = datetime.fromisoformat(logged)
        except ValueError:
            pass
        else:
            if time.tzinfo is not None:
                return time
    return datetime.fromisoformat(received)
