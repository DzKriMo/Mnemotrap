"""Follows each attacker from the first contact through every host.

An attacker is recognised by the address they come from until they log in. From
then on the audit session number identifies everything they run, and an SSH
connection leaving that session leads to the next host:

    address -> login on host A -> session on A -> SSH from A -> login on host B

The links arrive in separate events from different hosts, so observations are
held for a moment and processed in the order they happened.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from mnemotrap.actions import Action, LoginOpened, Observation, SshDeparture, Status, Verb

DEPARTURE_WINDOW = timedelta(seconds=10)
"""Longest time from an SSH connection to its first login attempt."""
LOGIN_WINDOW = timedelta(seconds=5)
"""Longest time between the two log entries of one login."""


@dataclass(frozen=True)
class Settings:
    inactivity: timedelta = timedelta(minutes=30)
    """An address that is silent for longer starts a new session."""
    wait_after: timedelta = timedelta(seconds=60)
    """A pause at least this long inside a session is a `wait` action."""
    hold: timedelta = timedelta(seconds=2)
    """How long observations wait for earlier ones from other hosts."""


@dataclass
class Session:
    id: str
    origin: str
    """Address, host or account the session was first seen from."""
    started: datetime
    last_seen: datetime
    actions: list[Action] = field(default_factory=list)

    @property
    def hosts(self) -> list[str]:
        return list(dict.fromkeys(action.host for action in self.actions))


@dataclass(order=True)
class _Entry:
    time: datetime
    arrival: int
    item: Observation = field(compare=False)


class Sessioniser:
    def __init__(self, monitored: frozenset[str], settings: Settings | None = None) -> None:
        self._monitored = monitored
        self._settings = settings or Settings()
        self.sessions: list[Session] = []

        self._waiting: list[_Entry] = []
        self._arrivals = 0
        self._newest: datetime | None = None

        self._by_address: dict[str, Session] = {}
        self._by_login: dict[tuple[str, str], Session] = {}
        """Host and audit session number."""
        self._by_account: dict[tuple[str, str], Session] = {}
        """Host and account of the latest login."""
        # By host and SSH server process. The two halves of a login meet here:
        # the server log names the attacker, the audit log the session number,
        # and either can be stamped first.
        self._accepted: dict[tuple[str, int], tuple[datetime, Session]] = {}
        self._opened: dict[tuple[str, int], LoginOpened] = {}

        self._departures: list[SshDeparture] = []
        """Connections to another host that no login attempt has claimed yet."""
        self._arrived: dict[tuple[str, int], tuple[datetime, Session]] = {}
        """Connections that have been claimed, by host and server process."""

    def add(self, item: Observation) -> Iterator[tuple[Session, Action]]:
        """Take in an observation, and yield actions that found their session."""
        self._arrivals += 1
        heapq.heappush(self._waiting, _Entry(item.time, self._arrivals, item))
        self._newest = max(item.time, self._newest or item.time)
        yield from self._release()

    def tick(self, now: datetime) -> Iterator[tuple[Session, Action]]:
        """Yield actions that have waited long enough although nothing followed."""
        self._newest = max(now, self._newest or now)
        yield from self._release()

    def _release(self) -> Iterator[tuple[Session, Action]]:
        if self._newest is None:
            return
        settled = self._newest - self._settings.hold
        while self._waiting and self._waiting[0].time <= settled:
            yield from self._process(heapq.heappop(self._waiting).item)

    def flush(self) -> Iterator[tuple[Session, Action]]:
        while self._waiting:
            yield from self._process(heapq.heappop(self._waiting).item)

    def _process(self, item: Observation) -> Iterator[tuple[Session, Action]]:
        if isinstance(item, LoginOpened):
            self._opened[item.host, item.process] = item
            self._join_login(item.host, item.process)
        elif isinstance(item, SshDeparture):
            self._departures.append(item)
        else:
            session = self._session_of(item) or self._open(item)
            if pause := self._pause(session, item):
                session.actions.append(pause)
                yield session, pause
            session.actions.append(item)
            session.last_seen = max(session.last_seen, item.time)
            self._remember(session, item)
            yield session, item

    def _session_of(self, action: Action) -> Session | None:
        if action.login_session:
            return self._by_login.get((action.host, action.login_session))
        if action.origin in self._monitored:
            return self._departed(action)
        if action.origin:
            session = self._by_address.get(action.origin)
            is_active = session and action.time - session.last_seen <= self._settings.inactivity
            return session if is_active else None
        return self._by_account.get((action.host, action.account or ""))

    def _departed(self, action: Action) -> Session | None:
        """The session on the origin host whose SSH client made this attempt.

        One server process handles one connection, so its first attempt claims
        the oldest open connection between the two hosts, and later attempts of
        the same process follow. This keeps parallel attackers apart.
        """
        key = (action.host, action.process or 0)
        if (claimed := self._arrived.get(key)) and action.time - claimed[0] <= DEPARTURE_WINDOW:
            return claimed[1]
        self._departures = [
            item for item in self._departures if action.time - item.time <= DEPARTURE_WINDOW
        ]
        for item in self._departures:
            if (item.host, item.destination) != (action.origin, action.host):
                continue
            if session := self._by_login.get((item.host, item.login_session)):
                self._departures.remove(item)
                self._arrived[key] = (action.time, session)
                return session
        return None

    def _open(self, action: Action) -> Session:
        session = Session(
            # Derived from the first action, so that a replay gives the same id.
            id=f"{action.time:%Y%m%d-%H%M%S}-{action.evidence.fingerprint[:6]}",
            origin=action.origin or action.host,
            started=action.time,
            last_seen=action.time,
        )
        self.sessions.append(session)
        if action.login_session:
            self._by_login[action.host, action.login_session] = session
        elif action.origin and action.origin not in self._monitored:
            self._by_address[action.origin] = session
        return session

    def _remember(self, session: Session, action: Action) -> None:
        is_login = action.verb in (Verb.REQUEST_ACCESS, Verb.MOVE) and action.origin != action.host
        if is_login and action.status is Status.OK and action.process and action.account:
            self._by_account[action.host, action.account] = session
            self._accepted[action.host, action.process] = (action.time, session)
            self._join_login(action.host, action.process)

    def _join_login(self, host: str, process: int) -> None:
        accepted = self._accepted.get((host, process))
        opened = self._opened.get((host, process))
        # Process numbers are reused, so both halves must be close in time.
        if accepted and opened and abs(opened.time - accepted[0]) <= LOGIN_WINDOW:
            self._by_login[host, opened.login_session] = accepted[1]
            self._accepted.pop((host, process))
            self._opened.pop((host, process))

    def _pause(self, session: Session, action: Action) -> Action | None:
        if not session.actions or action.time - session.last_seen < self._settings.wait_after:
            return None
        return Action(
            time=session.last_seen,
            verb=Verb.WAIT,
            target="time://pause",
            status=Status.OK,
            host=action.host,
            origin=action.origin,
            account=action.account,
            login_session=action.login_session,
            rule="session-pause",
            evidence=action.evidence,
        )
