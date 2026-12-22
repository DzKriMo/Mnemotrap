"""What the mapper reports: actions, and the facts that link them.

An action says what an attacker did, to what, and whether it worked. The other
types carry no behaviour. They let the sessioniser follow one attacker
from login to login.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class Verb(StrEnum):
    OBSERVE = "observe"
    ENUMERATE = "enumerate"
    INSPECT = "inspect"
    REQUEST_ACCESS = "request_access"
    MOVE = "move"
    COLLECT = "collect"
    WAIT = "wait"


class Status(StrEnum):
    OK = "ok"
    DENIED = "denied"
    NOT_FOUND = "not_found"
    UNREACHABLE = "unreachable"
    ERROR = "error"


class Evidence(BaseModel):
    """The raw event an action was derived from."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fingerprint: str
    line: str


class Action(BaseModel):
    """One attacker action derived from raw evidence.

    `target` is a canonical string such as `ssh://deploy@web-01`. Two actions
    touch the same object exactly when their targets are equal.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    time: AwareDatetime
    verb: Verb
    target: str = Field(pattern=r"^[a-z]+://\S+$")
    status: Status
    host: str
    """Host that recorded the evidence."""
    origin: str | None = None
    """Lab host name or address the action came from."""
    account: str | None = None
    login_session: str | None = None
    """Audit session number, for actions seen inside a login on `host`."""
    process: int | None = None
    """Process number, for logins: the server process that accepted them."""
    rule: str
    """Mapping rule that produced the action."""
    evidence: Evidence

    @property
    def pair(self) -> tuple[Verb, str]:
        return self.verb, self.target


class LoginOpened(BaseModel):
    """A login got its audit session number."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    time: AwareDatetime
    host: str
    process: int
    login_session: str


class SshDeparture(BaseModel):
    """An SSH client inside a login session connected to another machine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    time: AwareDatetime
    host: str
    login_session: str
    destination: str
    """Host name if the destination is monitored, otherwise its address."""
    account: str | None = None
    """Account on the command line, empty if it names none. A departure is first
    reported without it, as None, and again once the command line is known."""


class SshArrival(BaseModel):
    """An SSH server accepted a connection, before any login."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    time: AwareDatetime
    host: str
    process: int
    origin: str
    """Host name if the client is monitored, otherwise its address."""


Observation = Action | LoginOpened | SshDeparture | SshArrival
