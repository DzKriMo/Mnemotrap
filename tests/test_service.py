"""Ingest, worker, store and API against a real Redis and PostgreSQL.

Skipped unless both are given:

    MNEMOTRAP_TEST_REDIS_URL=redis://localhost:6379/0
    MNEMOTRAP_TEST_DATABASE_URL=postgresql://postgres:test@localhost/postgres

Both are emptied by the tests.
"""

import gzip
import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from psycopg import connect
from redis import Redis
from starlette.websockets import WebSocketDisconnect

from mnemotrap.inventory import Inventory
from mnemotrap.service import api, ingest
from mnemotrap.service.settings import CHANNEL, Settings
from mnemotrap.service.store import Store
from mnemotrap.service.worker import Worker

REDIS_URL = os.environ.get("MNEMOTRAP_TEST_REDIS_URL", "")
DATABASE_URL = os.environ.get("MNEMOTRAP_TEST_DATABASE_URL", "")
RECORDING = Path(__file__).parent / "fixtures" / "parallel" / "archives.json.gz"

pytestmark = pytest.mark.skipif(
    not (REDIS_URL and DATABASE_URL), reason="needs a test Redis and PostgreSQL"
)


@pytest.fixture
def settings() -> Settings:
    Redis.from_url(REDIS_URL).flushdb()
    with connect(DATABASE_URL) as connection:
        connection.execute("DROP TABLE IF EXISTS actions, sessions, coverage")
    return Settings(REDIS_URL, DATABASE_URL, Path(), None, ("testserver",))


@pytest.fixture
def store(settings: Settings) -> Iterator[Store]:
    store = Store(DATABASE_URL)
    store.open()
    yield store
    store.close()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(api.create_app(settings)) as client:
        yield client


def deliver(settings: Settings, lines: list[str]) -> None:
    with TestClient(ingest.create_app(settings)) as client:
        for start in range(0, len(lines), 400):
            body = "\n".join(json.dumps({"log": line}) for line in lines[start : start + 400])
            assert client.post("/events", content=body).status_code == 204


def work(store: Store, inventory: Inventory) -> None:
    """A fresh worker reads the whole stream, then has nothing left to do."""
    worker = Worker(Redis.from_url(REDIS_URL), store, inventory)
    for _ in range(12):
        worker.step()


def snapshot(store: Store) -> list[object]:
    keep = {"id", "origin", "hosts", "action_count", "score"}
    rows = []
    for row in store.sessions():
        actions = (store.session(row["id"]) or {})["actions"]
        rows.append(({key: row[key] for key in keep}, actions))
    return rows


def test_restart_and_repeated_delivery_change_nothing(
    settings: Settings, store: Store, inventory: Inventory
) -> None:
    lines = gzip.decompress(RECORDING.read_bytes()).decode().splitlines()
    deliver(settings, lines)
    work(store, inventory)
    before = snapshot(store)
    assert len(before) == 6
    assert sum(row["action_count"] for row, _ in before) == 206

    store.label(before[0][0]["id"], "true_positive")
    deliver(settings, lines[-500:])
    work(store, inventory)
    assert snapshot(store) == before
    assert store.sessions()[0]["label"] == "true_positive"


def test_replay_removes_what_an_older_version_left(
    settings: Settings, store: Store, inventory: Inventory
) -> None:
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    before = snapshot(store)
    with connect(DATABASE_URL) as connection:
        for name, started in (("outdated", "2026-12-23"), ("older-than-the-stream", "2026-12-01")):
            connection.execute(
                "INSERT INTO sessions (id, origin, started, last_seen, hosts, action_count) "
                "VALUES (%s, 'x', %s, %s, '{}', 0)",
                (name, started, started),
            )
        connection.execute(
            "INSERT INTO actions"
            " (session_id, sequence, time, verb, target, status, host, rule, raw)"
            " SELECT id, action_count + 1, now(), 'x', 'x', 'x', 'x', 'x', 'x' FROM sessions"
            " WHERE action_count > 0"
        )
    work(store, inventory)
    after = snapshot(store)
    assert [row for row in after if row[0]["id"] != "older-than-the-stream"] == before
    assert len(after) == len(before) + 1


def test_a_malformed_event_is_skipped(
    settings: Settings, store: Store, inventory: Inventory
) -> None:
    good = gzip.decompress(RECORDING.read_bytes()).decode().splitlines()
    deliver(settings, ["not json", '{"agent": {}}', *good])
    work(store, inventory)
    assert len(store.sessions()) == 6
    invalid = [row for row in store.coverage() if row["kind"] == "invalid event"]
    assert invalid[0]["count"] == 2


def test_ingest_rejects_other_input(settings: Settings) -> None:
    with TestClient(ingest.create_app(settings)) as client:
        for body in ("text", "[1]", '{"message": "x"}'):
            assert client.post("/events", content=body).status_code == 400


def test_api_reads_and_labels_sessions(
    settings: Settings, store: Store, inventory: Inventory, client: TestClient
) -> None:
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    sessions = client.get("/api/sessions").json()
    scores = [session["score"] for session in sessions]
    assert scores == sorted(scores, reverse=True)

    path = f"/api/sessions/{sessions[0]['id']}"
    detail = client.get(path).json()
    assert len(detail["actions"]) == detail["action_count"]
    assert detail["actions"][0]["raw"]
    assert client.put(f"{path}/label", json={"label": "false_positive"}).status_code == 204
    assert client.get(path).json()["label"] == "false_positive"
    assert client.put(f"{path}/label", json={"label": "maybe"}).status_code == 422
    assert client.get("/api/sessions/none").status_code == 404
    assert {row["outcome"] for row in client.get("/api/coverage").json()} >= {"mapped", "ignored"}


def test_api_is_closed_to_other_sites(client: TestClient) -> None:
    assert client.get("/api/sessions", headers={"host": "evil.example"}).status_code == 400
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/api/live", headers={"origin": "http://evil.example"}),
    ):
        pass


def test_live_updates_name_the_changed_sessions(client: TestClient) -> None:
    redis = Redis.from_url(REDIS_URL)
    with client.websocket_connect("/api/live", headers={"origin": "http://testserver"}) as socket:
        while not redis.pubsub_numsub(CHANNEL)[0][1]:
            pass
        redis.publish(CHANNEL, '{"sessions":["a"]}')
        while not (message := socket.receive_json())["sessions"]:
            pass  # an empty list only keeps the connection alive
        assert message == {"sessions": ["a"]}
