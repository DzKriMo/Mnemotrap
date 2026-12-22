"""Scripted attacks for the lab, with a step log used as ground truth.

Every step runs one fixed command and records what the attacker did, in the
same (verb, target, status) terms the mapper produces:

    python attacks.py bruteforce
    python attacks.py all

One JSON object per step is appended to /var/log/attacker/steps.jsonl.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

STEP_LOG = Path("/var/log/attacker/steps.jsonl")
ADDRESSES = {"web-01": "10.77.0.11", "file-01": "10.77.0.12", "jump-01": "10.77.0.13"}
SSH_OPTIONS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=5",
    "-o", "NumberOfPasswordPrompts=1",
    "-o", "PreferredAuthentications=password",
]  # fmt: skip
STEP_PAUSE = 0.6


@dataclass(frozen=True)
class Login:
    """One account on one host, and the ssh commands to use it."""

    account: str
    password: str
    host: str

    @property
    def target(self) -> str:
        return f"ssh://{self.account}@{self.host}"

    @property
    def socket(self) -> str:
        return f"/tmp/mux-{self.account}-{self.host}"

    def open_command(self) -> list[str]:
        """Authenticate and leave a shared connection open in the background.

        nohup is needed because sshpass closes its terminal on exit, and the
        hangup can kill the background connection before it has detached.
        """
        return [
            "sshpass", "-p", self.password, "nohup", "ssh", *SSH_OPTIONS,
            "-o", "ControlMaster=yes", "-S", self.socket, "-f", "-N",
            f"{self.account}@{ADDRESSES[self.host]}",
        ]  # fmt: skip

    def wrap(self, command: str) -> str:
        """Run a command over the shared connection, without a new login."""
        address = f"{self.account}@{ADDRESSES[self.host]}"
        return shlex.join(["ssh", *SSH_OPTIONS, "-S", self.socket, address, command])

    def close_command(self) -> list[str]:
        return ["ssh", "-S", self.socket, "-O", "exit", f"{self.account}@{ADDRESSES[self.host]}"]


@dataclass
class Session:
    """An attack run: a chain of logins, each opened from the previous host."""

    attack: str
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    chain: list[Login] = field(default_factory=list)
    count: int = 0

    def _execute(self, command: str) -> subprocess.CompletedProcess[str]:
        for login in reversed(self.chain):
            command = login.wrap(command)
        return subprocess.run(
            ["sh", "-c", command], capture_output=True, text=True, timeout=30, check=False
        )

    def step(self, verb: str, target: str, command: str) -> str:
        self.count += 1
        started = datetime.now(UTC)
        result = self._execute(command)
        status = classify(result)
        record = {
            "run_id": self.run_id,
            "attack": self.attack,
            "step": self.count,
            "started": started.isoformat(timespec="milliseconds"),
            "ended": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "origin": self.chain[-1].host if self.chain else "attacker",
            "verb": verb,
            "target": target,
            "status": status,
            "command": command,
        }
        with STEP_LOG.open("a", encoding="utf-8") as log:
            log.write(json.dumps(record) + "\n")
        print(f"{record['origin']:9} {verb:15} {target:40} {status}")
        time.sleep(STEP_PAUSE)
        return status

    def login(self, login: Login) -> bool:
        """Log in from the current position. From a lab host this is a move."""
        verb = "move" if self.chain else "request_access"
        status = self.step(verb, login.target, shlex.join(login.open_command()))
        if status == "ok":
            self.chain.append(login)
        return status == "ok"

    def close(self) -> None:
        while self.chain:
            login = self.chain.pop()
            self._execute(shlex.join(login.close_command()))


def classify(result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode == 0:
        return "ok"
    message = result.stderr.lower()
    if result.returncode == 5 or "permission denied" in message:
        return "denied"
    if "no such file" in message:
        return "not_found"
    if any(text in message for text in ("refused", "timed out", "no route")):
        return "unreachable"
    return "error"


INTERN = Login("intern", "summer2026", "jump-01")
DEPLOY = Login("deploy", "Dep1oy-web", "web-01")
BACKUP = Login("svc_backup", "B4ckup-2026", "file-01")


def scan(session: Session) -> None:
    """Probe common ports on every host, from outside."""
    for host, address in ADDRESSES.items():
        for port in (22, 80, 445):
            session.step("inspect", f"tcp://{host}:{port}", f"nc -zv -w 2 {address} {port}")


def bruteforce(session: Session) -> None:
    """Guess passwords, repeating the same list the way a simple tool does."""
    for account in ("root", "admin", "intern"):
        for password in ("123456", "password", "letmein"):
            guess = Login(account, password, "jump-01")
            session.step("request_access", guess.target, shlex.join(guess.open_command()))


def login(session: Session) -> None:
    """Log in with a known password and look around."""
    if not session.login(INTERN):
        return
    host = INTERN.host
    session.step("observe", f"host://{host}", "whoami")
    session.step("observe", f"host://{host}", "uname -a")
    session.step("enumerate", f"file://{host}/home", "ls -la /home")
    session.step("enumerate", f"file://{host}/root", "ls -la /root")
    session.step("inspect", "tcp://web-01:22", f"nc -zv -w 2 {ADDRESSES['web-01']} 22")
    session.step("inspect", "tcp://web-01:80", f"nc -zv -w 2 {ADDRESSES['web-01']} 80")


def lateral(session: Session) -> None:
    """Follow the credential chain from the jump host to the file server."""
    if not session.login(INTERN):
        return
    wrong = Login("deploy", "guess", "web-01")
    session.step("request_access", wrong.target, shlex.join(wrong.open_command()))
    if session.login(DEPLOY):
        session.step("observe", "host://web-01", "id")
        session.login(BACKUP)


def fileread(session: Session) -> None:
    """Reach the protected data and read it, with some failures on the way."""
    if not (session.login(INTERN) and session.login(DEPLOY)):
        return
    session.step(
        "collect", "file://web-01/srv/data/site/customers.csv", "cat /srv/data/site/customers.csv"
    )
    if not session.login(BACKUP):
        return
    for name in ("payroll.csv", "payroll.csv", "contracts/2026.csv", "budget.csv"):
        session.step("collect", f"file://file-01/srv/data/{name}", f"cat /srv/data/{name}")


ATTACKS: dict[str, Callable[[Session], None]] = {
    "scan": scan,
    "bruteforce": bruteforce,
    "login": login,
    "lateral": lateral,
    "fileread": fileread,
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("attack", choices=[*ATTACKS, "all"])
    chosen = parser.parse_args().attack
    for name in ATTACKS if chosen == "all" else [chosen]:
        print(f"== {name}")
        session = Session(name)
        try:
            ATTACKS[name](session)
        finally:
            session.close()


if __name__ == "__main__":
    main()
