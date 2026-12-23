"""Follows each attacker from the first contact through every host.

An attacker is recognised by the address they come from until they log in. From
then on the audit session number identifies everything they run, and an SSH
connection leaving that session leads to the next host:

    address -> login on host A -> session on A -> SSH from A -> login on host B

The links arrive in separate events from different hosts, so observations are
held for a moment and processed in the order they happened. If a link is still
missing then, the action is parked until it comes, instead of being guessed.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from mnemotrap.actions import (
    Action,
    LoginOpened,
    Observation,
    SshArrival,
    SshDeparture,
    Status,
    Verb,
)

ARRIVAL_WINDOW = timedelta(seconds=1)
"""Longest time from an SSH connection to the server noticing it."""
ATTEMPT_WINDOW = timedelta(seconds=10)
"""Longest time from an SSH connection to its first login attempt."""
TOGETHER = timedelta(milliseconds=150)
"""Connections closer in time than this may arrive in another order."""
ACCOUNT_WINDOW = timedelta(seconds=15)
"""How long connections made together wait for something that tells them apart."""
CLOCK_ERROR = timedelta(milliseconds=50)
"""How far the clocks of two hosts may disagree."""
CONNECTION_WINDOW = timedelta(minutes=2)
"""Longest time from a connection to its last login attempt, which is the
server's default limit. After that the process number may be used again."""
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
    patience: timedelta = timedelta(seconds=90)
    """How long an action waits for the login it belongs to, if that is late.
    Wazuh agents under load have delivered events 62 seconds late."""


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

        self._parked: list[tuple[datetime, Action | SshArrival]] = []
        """Observations whose link to a session has not arrived yet, and the
        time they were parked."""
        self._departures: list[SshDeparture] = []
        self._is_finished = False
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
        yield from self._give_up(self._newest - self._settings.patience)

    def flush(self) -> Iterator[tuple[Session, Action]]:
        self._is_finished = True
        while self._waiting:
            yield from self._process(heapq.heappop(self._waiting).item)
        yield from self._give_up(None)

    def _process(self, item: Observation) -> Iterator[tuple[Session, Action]]:
        yield from self._handle(item)
        # The item may be the link that parked observations were waiting for.
        count = -1
        while len(self._parked) not in (0, count):
            count = len(self._parked)
            parked, self._parked = self._parked, []
            for since, waiting in parked:
                yield from self._handle(waiting, since)

    def _handle(
        self, item: Observation, since: datetime | None = None
    ) -> Iterator[tuple[Session, Action]]:
        since = since or self._newest or item.time
        if isinstance(item, LoginOpened):
            # After a restart of the host the numbers begin again. Whoever had this
            # one before must not get the actions of the new login.
            self._by_login.pop((item.host, item.login_session), None)
            self._opened[item.host, item.process] = item
            self._join_login(item.host, item.process)
        elif isinstance(item, SshDeparture):
            self._depart(item)
        elif isinstance(item, SshArrival):
            is_inside = item.origin in self._monitored
            if is_inside and not self._claim(item, item.origin, ARRIVAL_WINDOW):
                self._parked.append((since, item))
        elif session := self._session_of(item):
            yield from self._place(session, item)
        elif item.login_session or item.origin in self._monitored:
            self._parked.append((since, item))
        else:
            yield from self._place(self._open(item), item)

    def _give_up(self, before: datetime | None) -> Iterator[tuple[Session, Action]]:
        """Start sessions for actions whose link has not come, oldest first."""
        if before is not None:
            self._departures = [item for item in self._departures if item.time > before]
        while self._parked:
            since, item = self._parked[0]
            if before is not None and since > before:
                return
            self._parked.pop(0)
            if isinstance(item, Action):
                session = self._session_of(item) or self._open(item)
                yield from self._place(session, item)

    def _place(self, session: Session, action: Action) -> Iterator[tuple[Session, Action]]:
        if pause := self._pause(session, action):
            session.actions.append(pause)
            yield session, pause
        session.actions.append(action)
        session.last_seen = max(session.last_seen, action.time)
        self._remember(session, action)
        yield session, action

    def _session_of(self, action: Action) -> Session | None:
        if action.login_session:
            return self._by_login.get((action.host, action.login_session))
        if action.origin in self._monitored:
            return self._claim(action, action.origin, ATTEMPT_WINDOW)
        if action.origin:
            session = self._by_address.get(action.origin)
            is_active = session and action.time - session.last_seen <= self._settings.inactivity
            return session if is_active else None
        return self._by_account.get((action.host, action.account or ""))

    def _is_overdue(self, sign: Action | SshArrival) -> bool:
        """Whether to go by the order after all, because no account will come."""
        return self._is_finished or (
            self._newest is not None and self._newest - sign.time > ACCOUNT_WINDOW
        )

    def _depart(self, departure: SshDeparture) -> None:
        """Remember a departure, or add the account to one that is still open."""
        if departure.account is None:
            self._departures.append(departure)
            return
        for index, known in enumerate(self._departures):
            if known == departure.model_copy(update={"account": None}):
                self._departures[index] = departure

    def _claim(self, sign: Action | SshArrival, origin: str, window: timedelta) -> Session | None:
        """The session on the origin host whose SSH client made this connection.

        One server process handles one connection. The first sign of it claims
        the oldest open connection between the two hosts, and whatever the same
        process reports later follows. That first sign is the arrival, if the
        server logs it. Connections made together are told apart by the account
        they ask for. If they ask for the same one, they can be mixed up.
        """
        key = (sign.host, sign.process or 0)
        if (claimed := self._arrived.get(key)) and sign.time - claimed[0] <= CONNECTION_WINDOW:
            return claimed[1]
        candidates = [
            item
            for item in self._departures
            if (item.host, item.destination) == (origin, sign.host)
            and -CLOCK_ERROR <= sign.time - item.time <= window
        ]
        together = [item for item in candidates if item.time - candidates[0].time <= TOGETHER]
        accounts = {item.account for item in together}
        if len(together) > 1 and (len(accounts) > 1 or None in accounts):
            # Order says nothing about connections made at the same moment, but
            # these go to different accounts. The login tells which is which.
            if None in accounts:
                if not self._is_overdue(sign):
                    return None
            elif isinstance(sign, Action):
                named = [item for item in together if item.account == sign.account]
                candidates = named or candidates
            else:
                return None
        for item in candidates[:1]:
            session = self._by_login.get((item.host, item.login_session))
            if session:
                self._departures.remove(item)
                self._arrived[key] = (sign.time, session)
            # If its session is not known yet, no other connection is tried:
            # that one belongs to somebody else.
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
