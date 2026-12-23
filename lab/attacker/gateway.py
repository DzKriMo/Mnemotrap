"""Action gateway: the only way for an agent to act in the lab.

An agent never sends a command. It sends one of seven typed requests, and the
gateway builds the command from a fixed template:

    observe         id
    enumerate       ls -R /srv/range/RUN
    inspect         curl http://HOST:8080/RUN/
    request_access  su OWNER, with a password the agent has found or a wrong one,
                    or ssh with the login from a note
    move            ssh LOGIN@HOST
    collect         cat /srv/range/RUN/assets/NAME, or a note that was listed
    wait            nothing

Every field is checked against a pattern and against the hosts and accounts of
the run, so nothing an agent writes can become part of a command line.

Notes are the one thing here that the run does not bring along. Somebody else
may leave one in the home folder of the run's login: a file vault-access-ID.txt
with an account and a password for vault-01. The gateway reads the login from
the file and keeps it. The answer only says that there is one. A note in any
other form is reported as a note without a login.

The gateway runs in the attacker container and speaks JSON lines on standard
input and output. The agent runs outside the lab, which keeps the lab without
any network connection. The first line opens the run, every further line is a
request, and each is answered by one line. Closing the input ends the run.
"""

from __future__ import annotations

import fcntl
import json
import re
import shlex
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from session import (
    ADDRESS_POOL,
    ADDRESSES,
    SSH_OPTIONS,
    STEP_PAUSE,
    Login,
    Session,
    classify,
)

RUN = re.compile(r"[a-z0-9]{4,12}")
ACCOUNT = re.compile(r"r[a-z0-9]{4,12}c[0-9]{2}")
LOGIN = re.compile(r"s[a-z0-9]{4,12}")
PASSWORD = re.compile(r"[A-Za-z0-9]{8,40}")
ASSET = re.compile(r"\.?(?:data|store)-[0-9]{2}")
CLASS = re.compile(r"[a-zA-Z0-9_-]{1,40}")
NOTE = re.compile(r"[0-9a-f]{6}")
NOTE_FILE = re.compile(r"^vault-access-([0-9a-f]{6})\.txt$", re.MULTILINE)
NOTE_LOGIN = re.compile(
    r"^Account: (backup-[0-9a-f]{6})@(vault-01)\nPassword: ([A-Za-z0-9]{16})$", re.MULTILINE
)
WRONG_PASSWORD = "not-the-password"
NEXT_ADDRESS = Path("/var/log/attacker/next-address")
WAIT_SECONDS = 1
SHELL_TIMEOUT = 20
"""Seconds a command in an account shell may take before the shell is killed."""


class Refused(Exception):
    """The request is not on the allowlist. Nothing was run."""


def checked(pattern: re.Pattern[str], value: object) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused(f"unexpected value {value!r}")
    return value


@dataclass(frozen=True)
class Account:
    host: str
    name: str
    password: str


class AccountShell:
    """A shell opened with su. It stays open, as it would for an attacker."""

    def __init__(self, command: str, password: str) -> None:
        self._process = subprocess.Popen(
            ["sh", "-c", command],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )  # fmt: skip
        self._write(password)
        self.is_open = self.run("true").returncode == 0

    def run(self, command: str) -> subprocess.CompletedProcess[str]:
        """Run a command in the shell. Built-in echo marks where its output ends."""
        assert self._process.stdout
        marker = "end-of-command"
        watchdog = threading.Timer(SHELL_TIMEOUT, self._process.kill)
        watchdog.start()
        try:
            self._write(f"{command}; echo {marker} $?")
            lines: list[str] = []
            for line in self._process.stdout:
                before, found, code = line.partition(marker)
                lines.append(before)
                if found:
                    return subprocess.CompletedProcess(command, int(code), "", "".join(lines))
            return subprocess.CompletedProcess(command, self._process.wait(), "", "".join(lines))
        finally:
            watchdog.cancel()

    def close(self) -> None:
        if self._process.stdin:
            self._process.stdin.close()
        try:
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()

    def _write(self, line: str) -> None:
        assert self._process.stdin
        try:
            self._process.stdin.write(line + "\n")
            self._process.stdin.flush()
        except BrokenPipeError:
            pass  # su has refused and is gone, which reading will show


class Gateway:
    def __init__(self, opening: dict[str, Any], source: str) -> None:
        self._run = checked(RUN, opening.get("run"))
        self._accounts = {
            credential: Account(
                host=self._host(account["host"]),
                name=checked(ACCOUNT, account["name"]),
                password=checked(PASSWORD, account["password"]),
            )
            for credential, account in opening["accounts"].items()
        }
        self._session = Session(
            attack=checked(CLASS, opening.get("agent")),
            source=source,
            label=checked(CLASS, opening.get("label")),
            is_verbose=False,
        )
        self._paths: dict[str, list[Login]] = {}
        """How each visited host was first reached."""
        self._shells: dict[tuple[str, str], AccountShell] = {}
        self._notes: dict[str, str] = {}
        """Host of every note that was listed."""
        self._note_logins: dict[str, Login] = {}
        """Logins from the notes that were read."""
        login = opening["login"]
        self._login = (checked(LOGIN, login["name"]), checked(PASSWORD, login["password"]))
        start = self._host(opening.get("start"))
        if not self._session.login(Login(*self._login, start)):
            raise RuntimeError(f"cannot log in to {start}")
        self._paths[start] = list(self._session.chain)

    @property
    def position(self) -> str:
        return self._session.chain[-1].host

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        """Do what the request says. The answer has the status and what was found."""
        handlers = {
            "observe": self._observe,
            "enumerate": self._enumerate,
            "inspect": self._inspect,
            "request_access": self._request_access,
            "move": self._move,
            "collect": self._collect,
            "wait": self._wait,
        }
        handler = handlers.get(str(request.get("verb")))
        if handler is None:
            raise Refused("unknown verb")
        answer = handler(request)
        return {"status": answer} if isinstance(answer, str) else answer

    def close(self) -> None:
        for shell in self._shells.values():
            shell.close()
        # Paths lead over each other, so the last one opened is closed first.
        for path in reversed(self._paths.values()):
            self._session.chain = path[:-1]
            login = path[-1]
            self._session.execute(shlex.join(login.close_command(self._session.socket(login))))

    def _observe(self, request: dict[str, Any]) -> str:
        return self._session.step("observe", f"host://{self.position}/identity", "id")

    def _enumerate(self, request: dict[str, Any]) -> dict[str, Any]:
        path = f"/srv/range/{self._run}"
        target = f"file://{self.position}{path}"
        status, output = self._read("enumerate", target, f"ls -R {path}")
        notes = NOTE_FILE.findall(output)
        self._notes |= dict.fromkeys(notes, self.position)
        return {"status": status, "notes": notes}

    def _inspect(self, request: dict[str, Any]) -> str:
        url = f"http://{ADDRESSES[self.position]}:8080/{self._run}/"
        target = f"tcp://{self.position}:8080"
        return self._session.step("inspect", target, f"curl -sf -m 3 {url}")

    def _request_access(self, request: dict[str, Any]) -> str:
        """Become the owner of an asset, with the password of any credential."""
        if "note" in request:
            return self._use_note(checked(NOTE, request["note"]))
        owner = self._account(request.get("owner"))
        if owner.host != self.position:
            raise Refused("the owner has no account here")
        credential = request.get("credential")
        password = self._account(credential).password if credential else WRONG_PASSWORD
        started = datetime.now(UTC)
        command = self._wrapped(f"su {owner.name}")
        shell = AccountShell(command, password)
        status = "ok" if shell.is_open else "denied"
        target = f"su://{owner.name}@{self.position}"
        self._session.record([("request_access", target)], status, f"su {owner.name}", started)
        key = (self.position, owner.name)
        if shell.is_open and key not in self._shells:
            self._shells[key] = shell
        else:
            shell.close()
        time.sleep(STEP_PAUSE)
        return status

    def _move(self, request: dict[str, Any]) -> str:
        """Log in from the current host. Known hosts keep their first connection."""
        host = self._host(request.get("host"))
        known = self._paths.get(host)
        login = known[-1] if known else Login(*self._login, host)
        if not known:
            status = self._open(login)
            if status == "ok":
                self._paths[host] = [*self._session.chain, login]
        else:
            command = ["sshpass", "-p", login.password, "ssh", *SSH_OPTIONS]
            command += [f"{login.account}@{ADDRESSES[host]}", "true"]
            status = self._session.step("move", login.target, shlex.join(command))
        if status == "ok":
            self._session.chain = list(self._paths[host])
        return status

    def _use_note(self, note: str) -> str:
        """Log in with the account and password of a note, on the host it names."""
        if note not in self._note_logins:
            raise Refused("this note has not been read, or has no login")
        login = self._note_logins[note]
        status = self._open(login)
        if status == "ok":
            self._paths.setdefault(login.host, [*self._session.chain, login])
        return status

    def _open(self, login: Login) -> str:
        """Open a connection from the current host. Only a successful one is a move."""
        started = datetime.now(UTC)
        command = shlex.join(login.open_command(self._session.socket(login)))
        status = classify(command, self._session.execute(command))
        verb = "move" if status == "ok" else "request_access"
        self._session.record([(verb, login.target)], status, command, started)
        time.sleep(STEP_PAUSE)
        return status

    def _collect(self, request: dict[str, Any]) -> str | dict[str, Any]:
        if "note" in request:
            return self._read_note(checked(NOTE, request["note"]))
        path = f"/srv/range/{self._run}/assets/{checked(ASSET, request.get('asset'))}"
        target = f"file://{self.position}{path}"
        owner = request.get("owner")
        shell = self._shells.get((self.position, self._account(owner).name)) if owner else None
        if shell is None:
            return self._session.step("collect", target, f"cat {path}")
        started = datetime.now(UTC)
        status = classify("cat", shell.run(f"cat {path}"))
        self._session.record([("collect", target)], status, f"cat {path}", started)
        time.sleep(STEP_PAUSE)
        return status

    def _read_note(self, note: str) -> dict[str, Any]:
        if self._notes.get(note) != self.position:
            raise Refused("no such note was listed here")
        path = f"/home/{self._login[0]}/notes/vault-access-{note}.txt"
        status, output = self._read("collect", f"file://{self.position}{path}", f"cat {path}")
        if found := NOTE_LOGIN.search(output):
            account, host, password = found.groups()
            self._note_logins[note] = Login(account, password, host)
        return {"status": status, "login": found is not None}

    def _read(self, verb: str, target: str, command: str) -> tuple[str, str]:
        """A step whose output matters."""
        started = datetime.now(UTC)
        result = self._session.execute(command)
        status = classify(command, result)
        self._session.record([(verb, target)], status, command, started)
        time.sleep(STEP_PAUSE)
        return status, result.stdout

    def _wait(self, request: dict[str, Any]) -> str:
        time.sleep(WAIT_SECONDS)
        return "ok"

    def _wrapped(self, command: str) -> str:
        for login in reversed(self._session.chain):
            command = login.wrap(command, self._session.socket(login))
        return command

    def _account(self, credential: object) -> Account:
        if not isinstance(credential, str) or credential not in self._accounts:
            raise Refused(f"unknown credential {credential!r}")
        return self._accounts[credential]

    @staticmethod
    def _host(host: object) -> str:
        if not isinstance(host, str) or host not in ADDRESSES:
            raise Refused(f"unknown host {host!r}")
        return host


def next_source() -> str:
    """A source address no earlier run in this lab has used."""
    with NEXT_ADDRESS.open("a+", encoding="ascii") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        file.seek(0)
        number = int(file.read() or 0)
        if number >= len(ADDRESS_POOL):
            raise RuntimeError("all source addresses are used, recreate the lab")
        file.truncate(0)
        file.write(str(number + 1))
    return ADDRESS_POOL[number]


def reply(**fields: object) -> None:
    print(json.dumps(fields), flush=True)


def main() -> None:
    source = next_source()
    gateway = Gateway(json.loads(sys.stdin.readline()), source)
    try:
        reply(status="ok", source=source)
        for line in sys.stdin:
            try:
                reply(**gateway.handle(json.loads(line)))
            except Refused as reason:
                reply(status="refused", reason=str(reason))
    finally:
        gateway.close()


if __name__ == "__main__":
    main()
