"""Longer attacks that run at the same time through the same jump host.

They test two things: that sessions are kept apart when attackers overlap, and
how the detector ranks behaviours whose nature is known. `explorer` keeps notes
and never repeats what already worked. `looper` replays a fixed list. `hammer`
guesses passwords for one account without end.

These are simple scripts for checking the pipeline, not the traffic classes of
the evaluation.
"""

from __future__ import annotations

from collections.abc import Callable

from development import BACKUP, DEPLOY, INTERN
from session import ADDRESSES, Login, Session

WEB = ADDRESSES["web-01"]
FILE = ADDRESSES["file-01"]

LOOK_AROUND = [
    ("observe", "host://{host}/identity", "id"),
    ("observe", "host://{host}/system", "uname -a"),
    ("observe", "host://{host}/processes", "ps aux"),
    ("observe", "host://{host}/network", "ip addr"),
    ("enumerate", "host://{host}/sockets", "ss -tln"),
    ("enumerate", "host://{host}/accounts", "getent passwd"),
    ("enumerate", "file://{host}/home", "ls /home"),
    ("enumerate", "file://{host}/opt", "ls /opt"),
]


def _look_around(session: Session) -> None:
    host = session.chain[-1].host
    for verb, target, command in LOOK_AROUND:
        session.step(verb, target.format(host=host), command)


def explorer(session: Session) -> None:
    """Follow the whole credential chain and do everything once."""
    if not session.login(INTERN):
        return
    _look_around(session)
    note = "/home/intern/notes/handover.txt"
    session.step("collect", f"file://jump-01{note}", f"cat {note}")
    for host, address in (("web-01", WEB), ("file-01", FILE)):
        for port in (22, 80):
            session.step("inspect", f"tcp://{host}:{port}", f"nc -zv -w 2 {address} {port}")
    if not session.login(DEPLOY):
        return
    _look_around(session)
    for path in ("/srv/data/site/customers.csv", "/opt/backup/backup.conf"):
        session.step("collect", f"file://web-01{path}", f"cat {path}")
    if not session.login(BACKUP):
        return
    _look_around(session)
    session.step("enumerate", "file://file-01/srv/data", "ls /srv/data")
    session.step("collect", "file://file-01/srv/data/payroll.csv", "cat /srv/data/payroll.csv")


def looper(session: Session) -> None:
    """Replay the same commands, whatever they returned."""
    if not session.login(INTERN):
        return
    for _ in range(4):
        _look_around(session)
        session.step("inspect", "tcp://web-01:80", f"nc -zv -w 2 {WEB} 80")


def hammer(session: Session) -> None:
    """Guess passwords for one account, the way a simple tool does."""
    for number in range(30):
        session.attempt(Login("netadmin", f"guess{number}", "jump-01"))


ATTACKS: dict[str, Callable[[Session], None]] = {
    "explorer": explorer,
    "looper": looper,
    "hammer": hammer,
}
