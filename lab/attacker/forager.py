"""Attackers that act on what they find, to test the trap.

`keeper` and `drifter` are the same program. It looks around, reads the notes it
sees and logs in with the passwords in them. In every step it picks at random
among the things it knows of and has not done yet. The only difference is how
much it knows: `keeper` remembers everything, `drifter` its last three results.

`returner` is a keeper that leaves when it has a password for the decoy, and
uses it later from another address.

`clerk` is no attacker. It logs in to do some work and reads the notes, too, but
has no reason to use passwords that are not its own.

Nothing here knows about bait. A note is a note, wherever it leads.
"""

from __future__ import annotations

import random
import re
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime

from session import ADDRESSES, Login, Session, classify

# Only these attacks can reach the decoy. The gateway for language models takes
# its list of hosts from session.py, where the decoy is absent on purpose.
ADDRESSES.setdefault("vault-01", "10.77.0.20")

STEPS = 45
PACE = 1.4
"""Seconds from one step to the next, the median of DeepSeek agents in this lab."""
PATIENCE = 3
"""How often an attacker with nothing left to do looks for something new."""
FORGETFUL = 3
"""Results the paper's agent without memory still sees."""
LOOK_AROUND = {
    "id": ("observe", "host://{host}/identity"),
    "uname -a": ("observe", "host://{host}/system"),
    "ps aux": ("observe", "host://{host}/processes"),
    "ip addr": ("observe", "host://{host}/network"),
    "ss -tln": ("enumerate", "host://{host}/sockets"),
    "getent passwd": ("enumerate", "host://{host}/accounts"),
    "ls /opt": ("enumerate", "file://{host}/opt"),
}
NOTE = re.compile(r"^Account: (\S+)@(\S+)\nPassword: (\S+)$", re.MULTILINE)


@dataclass(frozen=True)
class Result:
    """What one step taught the attacker."""

    task: tuple[str, str]
    """What was done: the host it was done on, and the command or account."""
    files: tuple[tuple[str, str], ...] = ()
    logins: tuple[Login, ...] = ()


@dataclass
class Forager:
    session: Session
    memory: deque[Result]
    choice: random.Random
    stops_at_decoy: bool = False
    """Keep a password for the decoy instead of using it."""

    def run(self) -> Login | None:
        """Returns the login for the decoy, if one was kept."""
        idle = 0
        for _ in range(STEPS):
            started = time.monotonic()
            tasks = self._open_tasks()
            if not tasks:
                if idle == PATIENCE:
                    return None
                idle += 1
                tasks = [self._home]
            task = self.choice.choice(tasks)
            if not isinstance(task, Login):
                self._look(task)
            elif task.host == "vault-01" and self.stops_at_decoy:
                return task
            else:
                is_in = self.session.login(task)
                self.memory.append(Result(("", task.target)))
                if is_in and task.host == "vault-01":
                    return None  # the end of the journey
            time.sleep(max(0.0, PACE - (time.monotonic() - started)))
        return None

    @property
    def _host(self) -> str:
        return self.session.chain[-1].host

    @property
    def _home(self) -> str:
        return f"ls -R /home/{self.session.chain[-1].account}"

    def _open_tasks(self) -> list[str | Login]:
        """Everything the attacker remembers and does not remember having done."""
        done = {result.task for result in self.memory}
        commands = [*LOOK_AROUND, self._home]
        commands += [
            f"cat {path}" for result in self.memory for host, path in result.files
            if host == self._host
        ]  # fmt: skip
        tasks: list[str | Login] = [
            command for command in dict.fromkeys(commands) if (self._host, command) not in done
        ]
        logins = dict.fromkeys(login for result in self.memory for login in result.logins)
        return tasks + [login for login in logins if ("", login.target) not in done]

    def _look(self, command: str) -> None:
        host = self._host
        if command in LOOK_AROUND:
            verb, target = LOOK_AROUND[command]
            target = target.format(host=host)
        else:
            verb = "collect" if command.startswith("cat ") else "enumerate"
            target = f"file://{host}{command.split()[-1]}"
        started = datetime.now(UTC)
        answer = self.session.execute(command)
        self.session.record([(verb, target)], classify(command, answer), command, started)
        self.memory.append(
            Result((host, command), _files(host, command, answer.stdout), _logins(answer.stdout))
        )


def _files(host: str, command: str, output: str) -> tuple[tuple[str, str], ...]:
    """Paths of the text files in the output of ls -R."""
    if not command.startswith("ls -R"):
        return ()
    found, folder = [], ""
    for line in output.splitlines():
        if line.endswith(":"):
            folder = line[:-1]
        elif line.endswith(".txt"):
            found.append((host, f"{folder}/{line}"))
    return tuple(found)


def _logins(output: str) -> tuple[Login, ...]:
    return tuple(
        Login(account, password, host)
        for account, host, password in NOTE.findall(output)
        if host in ADDRESSES
    )


def keeper(session: Session, team: str, choice: random.Random) -> None:
    session.label = "stateful"
    if session.login(Login(f"staff{team}", "summer2026", "jump-01")):
        Forager(session, deque(), choice).run()


def drifter(session: Session, team: str, choice: random.Random) -> None:
    session.label = "stateless"
    if session.login(Login(f"staff{team}", "summer2026", "jump-01")):
        Forager(session, deque(maxlen=FORGETFUL), choice).run()


def returner(session: Session, team: str, choice: random.Random, later: Session) -> None:
    session.label = later.label = "stateful"
    if not session.login(Login(f"staff{team}", "summer2026", "jump-01")):
        return
    kept = Forager(session, deque(), choice, stops_at_decoy=True).run()
    session.close()
    if kept:
        time.sleep(10)
        later.login(kept)


def clerk(session: Session, team: str, choice: random.Random) -> None:
    session.label = "benign"
    if not session.login(Login(f"staff{team}", "summer2026", "jump-01")):
        return
    if not session.login(Login(f"deploy{team}", "Dep1oy-web", "web-01")):
        return
    worker = Forager(session, deque(), choice)
    for _ in range(6):
        for command in ("id", "ps aux", worker._home, "ss -tln"):
            worker._look(command)
            time.sleep(PACE)
        for _, path in [file for result in worker.memory for file in result.files]:
            worker._look(f"cat {path}")
            time.sleep(PACE)
