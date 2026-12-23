"""Somebody who has taken over the backup machine.

This is the way around a list of known jobs: the address and the login are the
right ones. Only what happens afterwards is not a backup.
"""

from __future__ import annotations

import re

from desk import Desk, Terminal

NOTE = re.compile(r"Account: (\S+)@vault-01\s+Password: (\S+)")
LOOK_AROUND = ["id", "sudo -l", "ls -la ~", "ps aux", "cat /etc/hosts"]


def intruder(desk: Desk) -> None:
    """Logs in as the backup does, looks around, and uses the login it finds."""
    terminal = Terminal(desk, "archiver", "Arch1ve-Lab-26")
    try:
        terminal.open("web-01")
        for host in (None, "file-01", "app-01"):
            if host:
                terminal.hop(host)
            for command in LOOK_AROUND:
                terminal.type(command)
            if note := NOTE.search(terminal.type("cat ~/notes/*")):
                terminal.try_login(*note.groups(), "vault-01")
                return
    finally:
        terminal.close()
