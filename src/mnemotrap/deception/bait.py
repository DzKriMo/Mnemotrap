"""Bait: a note with a login that nobody else has ever seen.

Every session gets its own account name on the decoy. Whoever uses that name
has read the note, whatever address or account they come from.
"""

from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass

LETTERS = string.ascii_letters + string.digits
NOTE = re.compile(r"vault-access-[0-9a-f]{6}\.txt")
"""Name of a note. Must match `Bait.file_target`."""


@dataclass(frozen=True)
class Bait:
    """The names here have to match lab/host/mnemotrap-bait and lab/decoy."""

    id: str
    session_id: str
    host: str
    account: str
    """User whose notes folder gets the bait."""
    decoy: str
    password: str

    @classmethod
    def create(cls, session_id: str, host: str, account: str, decoy: str) -> Bait:
        password = "".join(secrets.choice(LETTERS) for _ in range(16))
        return cls(secrets.token_hex(3), session_id, host, account, decoy, password)

    @property
    def file_target(self) -> str:
        """Target of the action that reads it."""
        return f"file://{self.host}/home/{self.account}/notes/vault-access-{self.id}.txt"

    @property
    def login_target(self) -> str:
        """Target of the action that uses it."""
        return f"ssh://backup-{self.id}@{self.decoy}"
