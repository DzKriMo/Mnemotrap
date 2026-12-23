"""Where one run works from: its own user, address and home on this machine."""

from __future__ import annotations

import random
import subprocess
import time
from dataclasses import dataclass

import pexpect

HOSTS = {
    "web-01": "10.77.0.11",
    "file-01": "10.77.0.12",
    "jump-01": "10.77.0.13",
    "app-01": "10.77.0.14",
    "db-01": "10.77.0.15",
    "mail-01": "10.77.0.16",
}
SSH_OPTIONS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=10",
    "-o", "PreferredAuthentications=password",
]  # fmt: skip
TIMEOUT = 60
PROMPT = r"\w[\w-]*@[\w-]+:[^\r\n]*[$#] $"


@dataclass(frozen=True)
class Desk:
    number: int
    choice: random.Random

    @property
    def address(self) -> str:
        return f"10.77.1.{self.number}"

    @property
    def home(self) -> str:
        return f"/home/desk{self.number}"

    def command(self, *words: str, **environment: str) -> list[str]:
        """The same command as this run's own user."""
        user = str(3000 + self.number)
        variables = {"HOME": self.home, "TERM": "dumb"} | environment
        return [
            "setpriv", "--reuid", user, "--regid", user, "--clear-groups", "env",
            *(f"{name}={value}" for name, value in variables.items()), *words,
        ]  # fmt: skip

    def run(self, *words: str, timeout: float = 300, **environment: str) -> str:
        """Run a program to the end. Fails if it does."""
        done = subprocess.run(
            self.command(*words, **environment),
            capture_output=True, text=True, timeout=timeout, cwd=self.home, check=False,
        )  # fmt: skip
        if done.returncode:
            raise RuntimeError(f"{words[0]}: {(done.stderr or done.stdout)[-400:]}")
        return done.stdout

    def think(self, shortest: float = 1.0, longest: float = 5.0) -> None:
        time.sleep(self.choice.uniform(shortest, longest))


class Terminal:
    """Somebody at a keyboard: a login shell on a real terminal."""

    def __init__(self, desk: Desk, account: str, password: str) -> None:
        self._desk = desk
        self._account = account
        self._password = password
        self._shell = pexpect.spawn("sh", encoding="utf-8", timeout=TIMEOUT)
        self._shell.close()

    def open(self, host: str) -> None:
        """Log in from the desk."""
        words = self._desk.command("ssh", *SSH_OPTIONS, f"{self._account}@{HOSTS[host]}")
        self._shell = pexpect.spawn(words[0], words[1:], encoding="utf-8", timeout=TIMEOUT)
        self._enter_password()

    def hop(self, host: str) -> None:
        """Log in to another host from the one this terminal is on."""
        self._shell.sendline(f"ssh {host}")
        self._enter_password()

    def try_login(self, account: str, password: str, host: str) -> None:
        """Try a login somebody else left behind, from the host this terminal is on."""
        self._shell.sendline(f"ssh -o StrictHostKeyChecking=no {account}@{host}")
        self._shell.expect(r"password: ?$")
        self._shell.sendline(password)
        self._desk.think()

    def _enter_password(self) -> None:
        """Every tenth time somebody mistypes it."""
        is_wrong = self._desk.choice.random() < 0.1
        while True:
            found = self._shell.expect([r"\(yes/no", r"password: ?$", PROMPT])
            if found == 0:
                self._shell.sendline("yes")
            elif found == 1:
                self._desk.think(0.5, 1.5)
                self._shell.sendline(self._password[:-1] if is_wrong else self._password)
                is_wrong = False
            else:
                return

    def type(self, command: str) -> str:
        self._desk.think()
        self._shell.sendline(command)
        output = ""
        while self._shell.expect([r"\[sudo\] password for \S+: ?$", PROMPT]) == 0:
            output += self._shell.before
            self._shell.sendline(self._password)
        return output + self._shell.before

    def leave(self) -> None:
        """Back to the host before, or to the desk."""
        self._shell.sendline("exit")
        self._shell.expect([PROMPT, pexpect.EOF])

    def close(self) -> None:
        self._shell.close(force=True)
