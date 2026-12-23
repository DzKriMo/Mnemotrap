"""Storage of the trap: mode, bait, and a log of everything that was decided."""

from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Any, Literal

from psycopg import Connection
from psycopg_pool import ConnectionPool

from mnemotrap.deception.bait import Bait

Mode = Literal["off", "dry_run", "on"]
Decision = Literal["approve", "reject", "remove"]
Actor = Literal["policy", "analyst", "actuator", "host"]

DECISIONS: dict[Decision, tuple[Collection[str], str]] = {
    "approve": (("proposed",), "approved"),
    "reject": (("proposed",), "rejected"),
    "remove": (("approved", "sent", "planted", "failed"), "removing"),
}
"""For each decision the states it is possible in, and the state it leads to."""
REPORTS = {
    "planted": (("sent", "failed"), "planted"),
    "removed": (("removing",), "removed"),
    "failed": (("sent",), "failed"),
}
"""The same for what the script on the host reports."""
IN_PLACE = ("approved", "sent", "planted", "removing")


class TrapStore:
    def __init__(self, pool: ConnectionPool) -> None:
        self._pool = pool

    def mode(self) -> Mode:
        return self._all("SELECT mode FROM trap_settings")[0]["mode"]

    def set_mode(self, mode: Mode) -> None:
        with self._pool.connection() as connection:
            connection.execute("UPDATE trap_settings SET mode = %s", (mode,))
            _log(connection, "analyst", f"mode {mode}")

    def is_enough(self, session_id: str, host: str, most: int) -> bool:
        """Whether a session needs no bait on this host."""
        [found] = self._all(
            "SELECT count(*) AS total, count(*) FILTER (WHERE host = %s) AS here, "
            "(SELECT count(*) FROM bait_touches WHERE owner_id = %s) AS touches "
            "FROM baits WHERE session_id = %s",
            host,
            session_id,
            session_id,
        )
        return bool(found["here"] or found["touches"]) or found["total"] >= most

    def count_in_place(self) -> int:
        query = "SELECT count(*) FROM baits WHERE state = ANY(%s)"
        return self._all(query, list(IN_PLACE))[0]["count"]

    def add(self, bait: Bait, state: Literal["dry_run", "proposed", "approved"]) -> bool:
        """False if the session already has bait on this host."""
        with self._pool.connection() as connection:
            added = connection.execute(
                "INSERT INTO baits (id, session_id, host, account, password, file_target, "
                "login_target, state) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT DO NOTHING",
                (
                    bait.id,
                    bait.session_id,
                    bait.host,
                    bait.account,
                    bait.password,
                    bait.file_target,
                    bait.login_target,
                    state,
                ),
            )
            if added.rowcount:
                _log(connection, "policy", state, bait.id, f"{bait.account} on {bait.host}")
        return bool(added.rowcount)

    def decide(self, bait_id: str, decision: Decision) -> bool:
        """An analyst's decision. False if it is not possible in the current state."""
        before, after = DECISIONS[decision]
        return self.move(bait_id, before, after, "analyst")

    def report(self, bait_id: str, event: str, time: datetime, detail: str) -> bool:
        """What the script on the host says. Replays change nothing."""
        before, after = REPORTS[event]
        return self.move(
            bait_id, before, after, "host", detail, time if event == "planted" else None
        )

    def move(
        self,
        bait_id: str,
        before: Collection[str],
        after: str,
        actor: Actor,
        detail: str = "",
        planted: datetime | None = None,
    ) -> bool:
        """Change the state, if it is one of `before`."""
        with self._pool.connection() as connection:
            moved = connection.execute(
                "UPDATE baits SET state = %s, changed = clock_timestamp(), "
                "planted = coalesce(%s, planted) WHERE id = %s AND state = ANY(%s)",
                (after, planted, bait_id, list(before)),
            )
            if moved.rowcount:
                _log(connection, actor, after, bait_id, detail)
        return bool(moved.rowcount)

    def open(self) -> list[dict[str, Any]]:
        """Bait that may need a command, with its age in seconds in this state."""
        return self._all(
            "SELECT *, extract(epoch FROM clock_timestamp() - changed)::float AS age "
            "FROM baits WHERE state = ANY(%s) ORDER BY changed",
            list(IN_PLACE),
        )

    def all(self) -> list[dict[str, Any]]:
        """Every bait with the session it is for and everybody who touched it."""
        baits = self._all(
            "SELECT baits.*, sessions.origin FROM baits "
            "LEFT JOIN sessions ON sessions.id = baits.session_id ORDER BY changed DESC"
        )
        touches = self._all(
            "SELECT bait_touches.*, sessions.origin FROM bait_touches "
            "JOIN sessions ON sessions.id = bait_touches.session_id ORDER BY time"
        )
        for bait in baits:
            bait["touches"] = [touch for touch in touches if touch["bait_id"] == bait["id"]]
        return baits

    def for_session(self, session_id: str) -> list[dict[str, Any]]:
        """The bait of this session, and any other it has touched."""
        return [
            bait
            for bait in self.all()
            if bait["session_id"] == session_id
            or any(touch["session_id"] == session_id for touch in bait["touches"])
        ]

    def unbaited(self, session_id: str | None = None) -> list[dict[str, Any]]:
        """Who tried to log in to the decoy without bait: since when, how often, and
        with which account first. All sessions but known jobs, or only the given one."""
        return self._all(
            "SELECT session_id, origin, min(time) AS time, count(*) AS attempts, "
            "(array_agg(account ORDER BY sequence))[1] AS account "
            "FROM actions JOIN sessions ON sessions.id = session_id "
            "WHERE rule = 'decoy-login' AND target NOT IN (SELECT login_target FROM baits) "
            "AND NOT is_known_job AND (%s::text IS NULL OR session_id = %s) "
            "GROUP BY session_id, origin ORDER BY time DESC",
            session_id,
            session_id,
        )

    def log(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM trap_log ORDER BY id DESC LIMIT %s", limit)

    def _all(self, query: str, *parameters: object) -> list[dict[str, Any]]:
        with self._pool.connection() as connection:
            return connection.execute(query, parameters).fetchall()


def _log(
    connection: Connection, actor: Actor, event: str, bait_id: str | None = None, detail: str = ""
) -> None:
    connection.execute(
        "INSERT INTO trap_log (actor, event, bait_id, detail) VALUES (%s, %s, %s, %s)",
        (actor, event, bait_id, detail or None),
    )
