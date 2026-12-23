"""Runs attack steps over SSH and logs them as ground truth.

Every step runs one fixed command and records what the attacker did, in the
same (verb, target, status) terms the mapper produces. One JSON object per
action is appended to /var/log/attacker/steps.jsonl.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

STEP_LOG = Path("/var/log/attacker/steps.jsonl")
ADDRESSES = {
    "web-01": "10.77.0.11",
    "file-01": "10.77.0.12",
    "jump-01": "10.77.0.13",
    "app-01": "10.77.0.14",
    "db-01": "10.77.0.15",
    "mail-01": "10.77.0.16",
    "vault-01": "10.77.0.20",
}
SSH_OPTIONS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=5",
    "-o", "NumberOfPasswordPrompts=1",
    "-o", "PreferredAuthentications=password",
]  # fmt: skip
STEP_PAUSE = 0.6
ADDRESS_POOL = [f"10.77.0.{number}" for number in range(101, 251)]
DENIED = (
    "permission denied",
    "a password is required",
    "incorrect password",
    "not in the sudoers",
    "not allowed to execute",
    "authentication failure",
)


@dataclass(frozen=True)
class Login:
    """One account on one host, and the ssh commands to use it."""

    account: str
    password: str
    host: str

    @property
    def target(self) -> str:
        return f"ssh://{self.account}@{self.host}"

    def open_command(self, socket: str, source: str | None = None) -> list[str]:
        """Authenticate and leave a shared connection open in the background.

        nohup is needed because sshpass closes its terminal on exit, and the
        hangup can kill the background connection before it has detached.
        """
        return [
            "sshpass", "-p", self.password, "nohup", "ssh", *SSH_OPTIONS,
            *(("-b", source) if source else ()),
            "-o", "ControlMaster=yes", "-S", socket, "-f", "-N",
            f"{self.account}@{ADDRESSES[self.host]}",
        ]  # fmt: skip

    def wrap(self, command: str, socket: str) -> str:
        """Run a command over the shared connection, without a new login."""
        address = f"{self.account}@{ADDRESSES[self.host]}"
        return shlex.join(["ssh", *SSH_OPTIONS, "-S", socket, address, command])

    def close_command(self, socket: str) -> list[str]:
        return ["ssh", "-S", socket, "-O", "exit", f"{self.account}@{ADDRESSES[self.host]}"]


@dataclass
class Session:
    """An attack run: a chain of logins, each opened from the previous host."""

    attack: str
    source: str
    """Address the attack comes from."""
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    label: str | None = None
    """Traffic class of the run, if it has one."""
    chain: list[Login] = field(default_factory=list)
    count: int = 0
    is_verbose: bool = True

    def socket(self, login: Login) -> str:
        return f"/tmp/mux-{self.run_id}-{login.host}"

    def execute(self, command: str) -> subprocess.CompletedProcess[str]:
        for login in reversed(self.chain):
            command = login.wrap(command, self.socket(login))
        return subprocess.run(
            ["sh", "-c", command], capture_output=True, text=True, timeout=30, check=False
        )

    def step(self, verb: str, target: str, command: str, *also: tuple[str, str]) -> str:
        """Run a command. `also` lists further actions the same command performs."""
        started = datetime.now(UTC)
        status = classify(command, self.execute(command))
        self.record([(verb, target), *also], status, command, started)
        time.sleep(STEP_PAUSE)
        return status

    def record(
        self, actions: list[tuple[str, str]], status: str, command: str, started: datetime
    ) -> None:
        ended = datetime.now(UTC)
        origin = self.chain[-1].host if self.chain else "attacker"
        with STEP_LOG.open("a", encoding="utf-8") as log:
            for verb, target in actions:
                self.count += 1
                record = {
                    "run_id": self.run_id,
                    "attack": self.attack,
                    "step": self.count,
                    "started": started.isoformat(timespec="milliseconds"),
                    "ended": ended.isoformat(timespec="milliseconds"),
                    "origin": origin,
                    "source": self.source,
                    "label": self.label,
                    "verb": verb,
                    "target": target,
                    "status": status,
                    "command": command,
                }
                log.write(json.dumps(record) + "\n")
                if self.is_verbose:
                    print(f"{self.attack:11} {origin:9} {verb:15} {target:44} {status}")

    def login(self, login: Login) -> bool:
        """Log in from the current position. From a lab host this is a move."""
        status = self.attempt(login, "move" if self.chain else "request_access")
        if status == "ok":
            self.chain.append(login)
        return status == "ok"

    def attempt(self, login: Login, verb: str = "request_access") -> str:
        """Try to log in, without using the result."""
        source = None if self.chain else self.source
        command = login.open_command(self.socket(login), source)
        return self.step(verb, login.target, shlex.join(command))

    def close(self) -> None:
        while self.chain:
            login = self.chain.pop()
            self.execute(shlex.join(login.close_command(self.socket(login))))


def classify(command: str, result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode == 0:
        return "ok"
    message = result.stderr.lower()
    if result.returncode == 5 or any(text in message for text in DENIED):
        return "denied"
    if "no such file" in message:
        return "not_found"
    # Silent curl only leaves its exit code: 7 is refused, 28 is a timeout.
    if "curl" in command and result.returncode in (7, 28):
        return "unreachable"
    if any(text in message for text in ("refused", "timed out", "no route")):
        return "unreachable"
    return "error"
