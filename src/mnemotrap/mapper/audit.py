"""Decodes auditd events into the few system calls the mapper follows."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

RECORD = re.compile(r"(?:^|\s)type=(\w+) msg=audit\(\d+\.\d+:(\d+)\): ?")
FIELD = re.compile(r"(\w+(?:\[\d+\])?)=(\"[^\"]*\"|'[^']*'|\{[^}]*\}|\S+)")
ARGUMENT = re.compile(r"a(\d+)(?:\[(\d+)\])?$")
SOCKET_ADDRESS = re.compile(r"saddr_fam=inet6? laddr=(\S+) lport=(\d+)")

X86_64 = "c000003e"
AT_FDCWD = "ffffff9c"
WRITE_ONLY = 0o1
DIRECTORY = 0o040000
FILE_TYPE = 0o170000


class Call(StrEnum):
    EXEC = "exec"
    EXIT = "exit"
    CONNECT = "connect"
    OPEN = "open"
    OTHER = "other"


CALLS = {
    X86_64: {
        "59": Call.EXEC,
        "322": Call.EXEC,
        "231": Call.EXIT,
        "42": Call.CONNECT,
        "2": Call.OPEN,
        "257": Call.OPEN,
    },
    "40000003": {"11": Call.EXEC, "358": Call.EXEC, "252": Call.EXIT},
}

Fields = dict[str, str]


@dataclass(frozen=True)
class AuditEvent:
    """The records of one audit event, or of a part of it."""

    serial: int
    records: tuple[tuple[str, Fields], ...]

    @classmethod
    def parse(cls, message: str) -> AuditEvent:
        marks = list(RECORD.finditer(message))
        ends = [mark.start() for mark in marks[1:]] + [len(message)]
        records = tuple(
            (mark[1], _fields(message[mark.end() : end]))
            for mark, end in zip(marks, ends, strict=True)
        )
        return cls(serial=int(marks[0][2]), records=records)

    def first(self, record_type: str) -> Fields | None:
        return next((fields for name, fields in self.records if name == record_type), None)

    @property
    def call(self) -> Call | None:
        """The system call, or None if this part has no SYSCALL record."""
        if (fields := self.first("SYSCALL")) is None:
            return None
        return CALLS.get(fields["arch"], {}).get(fields["syscall"], Call.OTHER)

    @property
    def arguments(self) -> tuple[str, ...] | None:
        """Command line of an exec. Long arguments are split over several fields."""
        parts: dict[int, list[tuple[int, str]]] = {}
        for name, fields in self.records:
            if name != "EXECVE":
                continue
            for key, value in fields.items():
                if found := ARGUMENT.match(key):
                    parts.setdefault(int(found[1]), []).append((int(found[2] or 0), value))
        if not parts:
            return None
        return tuple(
            _text("".join(value for _, value in sorted(chunks)))
            for _, chunks in sorted(parts.items())
        )

    @property
    def path(self) -> tuple[str, bool] | None:
        """Path of the opened object and whether it is a directory."""
        for name, fields in self.records:
            if name == "PATH" and fields.get("nametype") != "PARENT" and "name" in fields:
                is_directory = int(fields.get("mode", "0"), 8) & FILE_TYPE == DIRECTORY
                return _text(fields["name"]), is_directory
        return None

    @property
    def owner(self) -> str:
        """Account that owns the opened object, empty if unknown."""
        for name, fields in self.records:
            if name == "PATH" and fields.get("nametype") != "PARENT":
                return fields.get("OUID", "").strip('"')
        return ""

    @property
    def granted(self) -> tuple[int, bool] | None:
        """For a verdict of sudo or su: its process number and the outcome."""
        fields = self.first("USER_CMD") or self.first("USER_AUTH")
        return (int(fields["pid"]), "res=success" in fields["msg"]) if fields else None

    @property
    def directory(self) -> str | None:
        fields = self.first("CWD")
        return _text(fields["cwd"]) if fields else None

    @property
    def peer(self) -> tuple[str, int] | None:
        """Address and port of an internet socket, None for other families."""
        if not (fields := self.first("SOCKADDR")):
            return None
        found = SOCKET_ADDRESS.search(fields.get("SADDR", ""))
        return (found[1], int(found[2])) if found else None


def _fields(text: str) -> Fields:
    # auditd separates its own interpretation of the fields with this character.
    return dict(FIELD.findall(text.replace("\x1d", " ")))


def _text(value: str) -> str:
    """Strings with unusual characters are logged as bare hexadecimal."""
    if value.startswith('"'):
        return value.replace('"', "")
    try:
        return bytes.fromhex(value).decode("utf-8", errors="replace")
    except ValueError:
        return value
