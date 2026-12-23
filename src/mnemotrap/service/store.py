"""PostgreSQL storage for sessions, actions, scores and mapping coverage."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from importlib import resources
from typing import Any, Literal

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from mnemotrap.detector.model import Score
from mnemotrap.mapper.mapper import Coverage
from mnemotrap.pipeline import Update
from mnemotrap.service.alarms import AlarmStore
from mnemotrap.service.traps import TrapStore

Label = Literal["true_positive", "false_positive"]

SAVE_SESSION = """
    INSERT INTO sessions
        (id, origin, started, last_seen, hosts, action_count, score, features, job,
         left_job_at)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (id) DO UPDATE SET
        last_seen = excluded.last_seen,
        hosts = excluded.hosts,
        action_count = excluded.action_count,
        score = excluded.score,
        features = excluded.features,
        job = excluded.job,
        left_job_at = excluded.left_job_at
"""
SAVE_ACTION = """
    INSERT INTO actions
        (session_id, sequence, time, verb, target, status, host, account, rule, raw,
         score, features)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (session_id, sequence) DO UPDATE SET
        time = excluded.time, verb = excluded.verb, target = excluded.target,
        status = excluded.status, host = excluded.host, account = excluded.account,
        rule = excluded.rule, raw = excluded.raw, score = excluded.score,
        features = excluded.features
"""
SAVE_COVERAGE = """
    INSERT INTO coverage (outcome, kind, count, example) VALUES (%s, %s, %s, %s)
    ON CONFLICT (outcome, kind) DO UPDATE SET
        count = excluded.count, example = excluded.example
"""
# A session is caught when it tries to log in to the decoy, with bait or without, or
# when somebody uses the bait that only this session was given: then both are the
# same attacker, or work together. A known job only reaches the decoy without bait
# if it is listed for it, so just the use of bait counts against it.
SESSIONS = """
    SELECT * FROM (
        SELECT sessions.*, CASE
            WHEN EXISTS (SELECT FROM bait_touches WHERE kind = 'used'
                         AND sessions.id IN (session_id, owner_id))
              OR NOT is_known_job
                 AND EXISTS (SELECT FROM actions WHERE rule = 'decoy-login'
                             AND session_id = sessions.id) THEN 'caught'
            WHEN EXISTS (SELECT FROM bait_touches WHERE kind = 'read'
                         AND session_id = sessions.id) THEN 'read'
            ELSE (SELECT state FROM baits WHERE session_id = sessions.id
                  ORDER BY state = 'proposed' DESC, changed DESC LIMIT 1)
        END AS trap
        FROM sessions
    ) AS ranked
    ORDER BY trap IS NOT DISTINCT FROM 'caught' DESC, score DESC NULLS LAST, last_seen DESC
"""


class Store:
    def __init__(self, url: str) -> None:
        self._pool = ConnectionPool(
            url, min_size=1, max_size=5, kwargs={"row_factory": dict_row}, open=False
        )
        self.traps = TrapStore(self._pool)
        self.alarms = AlarmStore(self._pool)

    def open(self) -> None:
        """Connect, waiting for the database if needed, and create the tables."""
        self._pool.open(wait=True, timeout=60)
        schema = resources.files("mnemotrap.service") / "schema.sql"
        with self._pool.connection() as connection:
            # Worker and API may start together.
            connection.execute("SELECT pg_advisory_xact_lock(4207)")
            connection.execute(schema.read_text(encoding="utf-8"))

    def close(self) -> None:
        self._pool.close()

    def save(self, updates: Iterable[Update], coverage: Coverage) -> None:
        """Store in one transaction. Saving the same updates again is harmless."""
        updates = list(updates)
        latest = {update.session.id: update for update in updates}
        with self._pool.connection() as connection, connection.cursor() as cursor:
            cursor.executemany(SAVE_SESSION, [_session_row(u) for u in latest.values()])
            cursor.executemany(SAVE_ACTION, [_action_row(u) for u in updates])
            cursor.executemany(SAVE_COVERAGE, _coverage_rows(coverage))

    def prune(self, since: datetime, sessions: Iterable[str]) -> None:
        """Remove what a replay from `since` on did not produce again.

        This happens after an update that maps or groups events differently.
        Sessions from before the oldest replayed event are kept.
        """
        with self._pool.connection() as connection:
            connection.execute(
                "DELETE FROM sessions WHERE started >= %s AND NOT id = ANY(%s)",
                (since, list(sessions)),
            )
            connection.execute(
                "DELETE FROM actions USING sessions WHERE session_id = id "
                "AND started >= %s AND sequence > action_count",
                (since,),
            )

    def sessions(self) -> list[dict[str, Any]]:
        """Caught sessions first, then by score."""
        return self._all(SESSIONS)

    def session(self, session_id: str) -> dict[str, Any] | None:
        found = self._all("SELECT * FROM sessions WHERE id = %s", session_id)
        if not found:
            return None
        actions = self._all(
            "SELECT * FROM actions WHERE session_id = %s ORDER BY sequence", session_id
        )
        return found[0] | {
            "actions": actions,
            "baits": self.traps.for_session(session_id),
            "alarms": self.alarms.for_session(session_id),
            "unbaited": next(iter(self.traps.unbaited(session_id)), None),
        }

    def label(self, session_id: str, label: Label | None) -> bool:
        """Record the analyst's verdict. False if there is no such session."""
        with self._pool.connection() as connection:
            result = connection.execute(
                "UPDATE sessions SET label = %s, "
                "labelled_at = CASE WHEN %s::text IS NULL THEN NULL ELSE now() END "
                "WHERE id = %s",
                (label, label, session_id),
            )
        return result.rowcount == 1

    def coverage(self) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM coverage ORDER BY outcome, count DESC, kind")

    def _all(self, query: str, *parameters: object) -> list[dict[str, Any]]:
        with self._pool.connection() as connection:
            return connection.execute(query, parameters).fetchall()


def _score_columns(score: Score | None) -> tuple[float | None, Jsonb | None]:
    """The score, and for each feature its value and its effect on the score."""
    if score is None:
        return None, None
    features = {
        name: {"value": score.values[name], "effect": effect}
        for name, effect in score.contributions.items()
    }
    return score.value, Jsonb(features)


def _session_row(update: Update) -> tuple[object, ...]:
    session, membership = update.session, update.membership
    return (
        session.id,
        session.origin,
        session.started,
        session.last_seen,
        session.hosts,
        len(session.actions),
        *_score_columns(update.session_score),
        membership.job if membership else None,
        membership.left_at if membership else None,
    )


def _action_row(update: Update) -> tuple[object, ...]:
    action = update.action
    return (
        update.session.id,
        update.sequence,
        action.time,
        action.verb,
        action.target,
        action.status,
        action.host,
        action.account,
        action.rule,
        action.evidence.line,
        *_score_columns(update.score),
    )


def _coverage_rows(coverage: Coverage) -> list[tuple[object, ...]]:
    rows: list[tuple[object, ...]] = []
    for outcome in ("mapped", "ignored", "unmapped"):
        for kind, count in getattr(coverage, outcome).items():
            example = coverage.examples.get(kind) if outcome == "unmapped" else None
            rows.append((outcome, kind, count, example.line if example else None))
    return rows
