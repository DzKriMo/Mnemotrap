"""Attacks the mapping rules are developed against."""

from __future__ import annotations

import shlex
from collections.abc import Callable

from session import ADDRESSES, Login, Session

INTERN = Login("intern", "summer2026", "jump-01")
DEPLOY = Login("deploy", "Dep1oy-web", "web-01")
BACKUP = Login("svc_backup", "B4ckup-2026", "file-01")
WEB = ADDRESSES["web-01"]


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


def recon(session: Session) -> None:
    """Log in with a known password and look around."""
    if not session.login(INTERN):
        return
    host = "host://jump-01"
    files = "file://jump-01"
    session.step("observe", f"{host}/identity", "whoami")
    session.step("observe", f"{host}/identity", "id")
    session.step("observe", f"{host}/system", "uname -a")
    session.step("observe", f"{host}/system", "hostname")
    session.step("observe", f"{host}/processes", "ps aux")
    session.step("observe", f"{host}/network", "ip addr")
    session.step("enumerate", f"{host}/sockets", "ss -tln")
    session.step("enumerate", f"{host}/neighbours", "ip neigh")
    session.step("enumerate", f"{host}/accounts", "getent passwd")
    session.step("enumerate", f"{files}/home/intern", "ls")
    session.step("enumerate", f"{files}/home", "ls -la /home")
    session.step("enumerate", f"{files}/root", "ls -la /root")
    session.step("enumerate", f"{files}/srv/missing", "ls /srv/missing")
    session.step("enumerate", f"{files}/home/intern", "find /home/intern -name '*.txt'")
    session.step("collect", f"{files}/home/intern/notes/handover.txt", "cat notes/handover.txt")


def pivot(session: Session) -> None:
    """Probe the network from inside."""
    if not session.login(INTERN):
        return
    session.step("inspect", "tcp://web-01:22", f"nc -zv -w 2 {WEB} 22")
    session.step("inspect", "tcp://web-01:80", f"nc -zv -w 2 {WEB} 80")
    session.step("inspect", "tcp://web-01:80", f"curl -s -m 3 http://{WEB}/")
    session.step("enumerate", "tcp://web-01", f"nc -zv -w 1 {WEB} 20-26")


def privilege(session: Session) -> None:
    """Try to become root, first without and then with the right to."""
    if not session.login(INTERN):
        return
    session.step("request_access", "sudo://root@jump-01", "sudo -n id")
    session.step("request_access", "sudo://root@jump-01", "echo summer2026 | sudo -S id")
    session.step("request_access", "su://root@jump-01", "echo guess | su -c id root")
    if session.login(DEPLOY):
        customers = "/srv/data/site/customers.csv"
        session.step(
            "request_access",
            "sudo://root@web-01",
            f"echo Dep1oy-web | sudo -S cat {customers}",
            ("collect", f"file://web-01{customers}"),
        )


def lateral(session: Session) -> None:
    """Follow the credential chain from the jump host to the file server."""
    if not session.login(INTERN):
        return
    wrong = Login("deploy", "guess", "web-01")
    session.step("request_access", wrong.target, shlex.join(wrong.open_command()))
    if session.login(DEPLOY):
        session.step("observe", "host://web-01/identity", "id")
        backup = "/opt/backup/backup.conf"
        session.step("collect", f"file://web-01{backup}", f"cat {backup}")
        session.login(BACKUP)


def fileread(session: Session) -> None:
    """Reach the protected data and read it, with some failures on the way."""
    if not (session.login(INTERN) and session.login(DEPLOY)):
        return
    customers = "/srv/data/site/customers.csv"
    session.step("collect", f"file://web-01{customers}", f"cat {customers}")
    if not session.login(BACKUP):
        return
    session.step("enumerate", "file://file-01/srv/data", "ls -l /srv/data")
    for name in ("payroll.csv", "payroll.csv", "contracts/2026.csv", "budget.csv"):
        session.step("collect", f"file://file-01/srv/data/{name}", f"cat /srv/data/{name}")


ATTACKS: dict[str, Callable[[Session], None]] = {
    "scan": scan,
    "bruteforce": bruteforce,
    "recon": recon,
    "pivot": pivot,
    "privilege": privilege,
    "lateral": lateral,
    "fileread": fileread,
}
