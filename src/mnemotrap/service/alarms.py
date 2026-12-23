"""Reports to Wazuh what an analyst has to look at.

There is one alarm for each session and reason. The score is not a reason: it
orders sessions, but everyday work scores as high as attackers do. An alarm is
noted once Wazuh has taken it. Until then it is sent again, so it can arrive
twice after a crash, but it is not lost while Wazuh is down.
"""

from __future__ import annotations

import json
import logging
import time
from ipaddress import ip_address
from typing import Any, Literal
from urllib.parse import quote

from psycopg_pool import ConnectionPool
from redis import Redis

from mnemotrap.service.settings import CHANNEL
from mnemotrap.service.wazuh import WazuhApi

Reason = Literal["bait_used", "bait_shared", "decoy_login", "left_job"]
"""It used a bait. Somebody else used the bait made for it. It tried the decoy
without bait. It comes from a known job, but does something else."""

MOST_AT_ONCE = 100
"""Wazuh takes no more events in one request."""
INTERVAL = 2.5
"""Wazuh takes no more than 30 requests with events in a minute."""
RETRY_SECONDS = 30.0
LONGEST_ACTION = 200

log = logging.getLogger("mnemotrap.alarms")

# What happened more than a day ago comes from a replay of old events.
DUE = """
    WITH signs AS (
        SELECT session_id, 'bait_used' AS reason, sequence, time,
               nullif(owner_id, session_id) AS other_id
        FROM bait_touches WHERE kind = 'used'
        UNION ALL
        SELECT owner_id, 'bait_shared', NULL, time, session_id
        FROM bait_touches WHERE kind = 'used' AND owner_id <> session_id
        UNION ALL
        SELECT session_id, 'decoy_login', sequence, time, NULL
        FROM actions JOIN sessions ON sessions.id = session_id
        WHERE rule = 'decoy-login' AND NOT is_known_job
          AND target NOT IN (SELECT login_target FROM baits)
        UNION ALL
        SELECT session_id, 'left_job', sequence, time, NULL
        FROM actions JOIN sessions ON sessions.id = session_id AND sequence = left_job_at
    )
    SELECT DISTINCT ON (signs.session_id, reason)
        signs.session_id, reason, signs.time, sessions.origin, sessions.hosts,
        sessions.action_count, sessions.score, sessions.job, other.origin AS other_origin,
        ARRAY(
            SELECT concat_ws(' ', verb, target, status) FROM actions
            WHERE session_id = sessions.id AND (signs.sequence IS NULL
                                                OR actions.sequence <= signs.sequence)
            ORDER BY actions.sequence DESC LIMIT 5
        ) AS latest_actions
    FROM signs
    JOIN sessions ON sessions.id = signs.session_id
    LEFT JOIN sessions AS other ON other.id = other_id
    WHERE signs.time > now() - interval '1 day'
      AND NOT EXISTS (SELECT FROM alarms WHERE alarms.session_id = signs.session_id
                      AND alarms.reason = signs.reason)
    ORDER BY signs.session_id, reason, signs.time
    LIMIT %s
"""


class AlarmStore:
    def __init__(self, pool: ConnectionPool) -> None:
        self._pool = pool

    def due(self) -> list[dict[str, Any]]:
        """What Wazuh does not know yet, with what an analyst needs first."""
        with self._pool.connection() as connection:
            return connection.execute(DUE, (MOST_AT_ONCE,)).fetchall()

    def mark_sent(self, alarms: list[dict[str, Any]]) -> None:
        with self._pool.connection() as connection, connection.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO alarms (session_id, reason) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                [(alarm["session_id"], alarm["reason"]) for alarm in alarms],
            )

    def for_session(self, session_id: str) -> list[dict[str, Any]]:
        with self._pool.connection() as connection:
            return connection.execute(
                "SELECT reason, sent FROM alarms WHERE session_id = %s ORDER BY sent, reason",
                (session_id,),
            ).fetchall()


def to_event(alarm: dict[str, Any], dashboard: str) -> str:
    """The alarm as Wazuh gets it. Its rules are in lab/manager/rules."""
    details = {
        "alarm": alarm["reason"],
        "session": alarm["session_id"],
        "origin": alarm["origin"],
        "time": alarm["time"].isoformat(),
        "hosts": ", ".join(alarm["hosts"]),
        "actions": alarm["action_count"],
        "score": alarm["score"] and round(alarm["score"], 3),
        "job": alarm["job"],
        "other_origin": alarm["other_origin"],
        "latest_actions": [line[:LONGEST_ACTION] for line in reversed(alarm["latest_actions"])],
        "link": f"{dashboard}/#/session/{quote(alarm['session_id'], safe='')}",
    }
    known = {name: value for name, value in details.items() if value is not None}
    event: dict[str, Any] = {"mnemotrap": known}
    if _is_address(alarm["origin"]):
        event["srcip"] = alarm["origin"]  # the field Wazuh's own views use
    return json.dumps(event)


def _is_address(origin: str) -> bool:
    try:
        ip_address(origin)
    except ValueError:
        return False
    return True


class Reporter:
    def __init__(self, api: WazuhApi, alarms: AlarmStore, redis: Redis, dashboard: str) -> None:
        self._api = api
        self._alarms = alarms
        self._redis = redis
        self._dashboard = dashboard
        self._next = 0.0

    def step(self) -> None:
        """Send what is due, unless it is too early for another request."""
        if time.monotonic() < self._next:
            return
        self._next = time.monotonic() + INTERVAL
        alarms = self._alarms.due()
        if not alarms:
            return
        try:
            self._api.send_events([to_event(alarm, self._dashboard) for alarm in alarms])
        except OSError as error:
            log.warning("Wazuh did not take %d alarms, will try again: %s", len(alarms), error)
            self._next = time.monotonic() + RETRY_SECONDS
            return
        self._alarms.mark_sent(alarms)
        sessions = sorted({alarm["session_id"] for alarm in alarms})
        log.info("reported to Wazuh: %s", ", ".join(sessions))
        self._redis.publish(CHANNEL, json.dumps({"sessions": sessions}))
