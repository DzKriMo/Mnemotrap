"""Ingest, worker, store and API against a real Redis and PostgreSQL.

Skipped unless both are given:

    MNEMOTRAP_TEST_REDIS_URL=redis://localhost:6379/0
    MNEMOTRAP_TEST_DATABASE_URL=postgresql://postgres:test@localhost/postgres

Both are emptied by the tests.
"""

import gzip
import json
import os
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from psycopg import connect
from redis import Redis
from starlette.websockets import WebSocketDisconnect

from mnemotrap.actions import Action, Evidence, Status, Verb
from mnemotrap.deception.bait import Bait
from mnemotrap.deception.policy import Policy
from mnemotrap.inventory import Inventory
from mnemotrap.known_jobs import KnownJobs, Membership
from mnemotrap.pipeline import Update
from mnemotrap.service import alarms, api, ingest
from mnemotrap.service.actuator import Actuator
from mnemotrap.service.settings import CHANNEL, Settings
from mnemotrap.service.store import Store
from mnemotrap.service.worker import Worker
from mnemotrap.sessioniser.sessioniser import Session

REDIS_URL = os.environ.get("MNEMOTRAP_TEST_REDIS_URL", "")
DATABASE_URL = os.environ.get("MNEMOTRAP_TEST_DATABASE_URL", "")
ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
RECORDING = Path(__file__).parent / "fixtures" / "parallel" / "archives.json.gz"

pytestmark = pytest.mark.skipif(
    not (REDIS_URL and DATABASE_URL), reason="needs a test Redis and PostgreSQL"
)


@pytest.fixture
def settings() -> Settings:
    Redis.from_url(REDIS_URL).flushdb()
    with connect(DATABASE_URL) as connection:
        connection.execute("DROP VIEW IF EXISTS bait_touches")
        connection.execute(
            "DROP TABLE IF EXISTS"
            " actions, sessions, coverage, baits, trap_log, trap_settings, alarms"
        )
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


class RecordingApi:
    """Stands in for Wazuh and notes what the hosts would have been told."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, ...]] = []
        self.events: list[dict] = []
        self.is_down = False

    def run(self, *command: str) -> None:
        if self.is_down:
            raise OSError("connection refused")
        self.commands.append(command)

    def send_events(self, events: list[str]) -> None:
        if self.is_down:
            raise OSError("connection refused")
        self.events += [json.loads(event)["mnemotrap"] for event in events]


@pytest.fixture
def policy(inventory: Inventory) -> Policy:
    return Policy.load(ROOT / "deploy" / "policy.yaml", inventory)


@pytest.fixture
def api_of_wazuh() -> RecordingApi:
    return RecordingApi()


@pytest.fixture
def actuator(api_of_wazuh: RecordingApi, store: Store, policy: Policy) -> Actuator:
    return Actuator(api_of_wazuh, store.traps, policy, Redis.from_url(REDIS_URL))


def new_bait(store: Store, session_id: str = "s", state: str = "approved") -> Bait:
    bait = Bait.create(session_id, "web-01", "deploy", "vault-01")
    assert store.traps.add(bait, state)
    return bait


def state_of(store: Store, bait: Bait) -> str:
    return next(row["state"] for row in store.traps.all() if row["id"] == bait.id)


def test_bait_is_planted_confirmed_and_removed(
    store: Store, actuator: Actuator, api_of_wazuh: RecordingApi
) -> None:
    store.traps.set_mode("on")
    bait = new_bait(store)
    assert not store.traps.add(bait, "approved"), "one bait per session and host"
    for _ in range(3):
        actuator.step()
    assert api_of_wazuh.commands == [("web-01", "plant", bait.id, "deploy", bait.password)]
    assert state_of(store, bait) == "sent"
    assert store.traps.report(bait.id, "planted", NOW, "")
    assert not store.traps.report(bait.id, "planted", NOW, ""), "a replay changes nothing"

    store.traps.set_mode("off")
    for _ in range(3):
        actuator.step()
    assert api_of_wazuh.commands[1:] == [("web-01", "remove", bait.id, "deploy")]
    assert store.traps.report(bait.id, "removed", NOW, "")
    actors = [(row["actor"], row["event"]) for row in reversed(store.traps.log())]
    assert actors == [
        ("analyst", "mode on"),
        ("policy", "approved"),
        ("actuator", "sent"),
        ("host", "planted"),
        ("analyst", "mode off"),
        ("actuator", "removing"),
        ("host", "removed"),
    ]


@pytest.mark.parametrize("mode", ["off", "dry_run"])
def test_nothing_is_planted_unless_switched_on(
    store: Store, actuator: Actuator, api_of_wazuh: RecordingApi, mode: str
) -> None:
    store.traps.set_mode(mode)
    bait = new_bait(store)
    actuator.step()
    assert api_of_wazuh.commands == []
    assert state_of(store, bait) == "rejected"


def test_an_unreachable_host_counts_as_failed(
    store: Store, actuator: Actuator, api_of_wazuh: RecordingApi
) -> None:
    store.traps.set_mode("on")
    api_of_wazuh.is_down = True
    bait = new_bait(store)
    actuator.step()
    assert state_of(store, bait) == "failed"


def test_an_analyst_decides_about_proposals(
    store: Store, client: TestClient, actuator: Actuator, api_of_wazuh: RecordingApi
) -> None:
    assert client.get("/api/trap").json()["mode"] == "off"
    assert client.put("/api/trap/mode", json={"mode": "on"}).status_code == 204
    assert client.put("/api/trap/mode", json={"mode": "loud"}).status_code == 422
    yes, no = new_bait(store, "a", "proposed"), new_bait(store, "b", "proposed")
    actuator.step()
    assert api_of_wazuh.commands == []

    def decide(bait: Bait, decision: str) -> int:
        path = f"/api/trap/baits/{bait.id}"
        return client.put(path, json={"decision": decision}).status_code

    assert (decide(yes, "approve"), decide(no, "reject")) == (204, 204)
    assert decide(no, "approve") == 409
    actuator.step()
    assert [command[2] for command in api_of_wazuh.commands] == [yes.id]


def test_worker_sets_bait_only_for_attackers_active_now(
    settings: Settings, store: Store, inventory: Inventory, policy: Policy
) -> None:
    """The recording is old, so replaying it must not plant anything."""
    store.traps.set_mode("on")
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    worker = Worker(Redis.from_url(REDIS_URL), store, inventory, policy)
    for _ in range(12):
        worker.step()
    assert store.traps.all() == []

    session = next(s for s in worker._pipeline.sessioniser.sessions if len(s.hosts) > 1)
    arrival = next(i for i, a in enumerate(session.actions) if a.host != session.hosts[0]) + 1
    fresh = session.actions[arrival].model_copy(update={"time": datetime.now(UTC)})
    early = replace(session, actions=[*session.actions[:arrival], fresh])
    worker._set_traps(policy, [Update(early, fresh, arrival + 1, None, None, None)] * 2)
    [bait] = store.traps.all()
    assert (bait["session_id"], bait["host"], bait["state"]) == (session.id, "web-01", "approved")


def test_a_known_job_gets_no_bait_until_it_does_something_else(
    store: Store, inventory: Inventory, policy: Policy
) -> None:
    store.traps.set_mode("on")
    worker = Worker(Redis.from_url(REDIS_URL), store, inventory, policy)
    action = Action(
        time=datetime.now(UTC),
        verb=Verb.OBSERVE,
        target="host://web-01/identity",
        status=Status.OK,
        host="web-01",
        account="archiver",
        login_session="7",
        rule="r",
        evidence=Evidence(fingerprint="0" * 16, line=""),
    )
    session = Session("s", "10.77.1.65", NOW, NOW, [action] * 30)
    update = Update(session, action, 30, None, None, None, Membership("Backup"))
    worker._set_traps(policy, [update])
    assert store.traps.all() == []
    worker._set_traps(policy, [replace(update, membership=Membership("Backup", 30))])
    assert [bait["host"] for bait in store.traps.all()] == ["web-01"]


def test_a_known_job_may_try_the_decoy_but_not_use_bait(
    settings: Settings, store: Store, inventory: Inventory, client: TestClient
) -> None:
    """Three attackers of the recording, taken for a scanner."""
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    job, former, thief, owner = (row["id"] for row in store.sessions()[:4])
    bait = new_bait(store, owner)
    with connect(DATABASE_URL) as connection:
        for session_id, left_at, target in (
            (job, None, "ssh://root@vault-01"),
            (former, 5, "ssh://root@vault-01"),
            (thief, None, bait.login_target),
        ):
            connection.execute(
                "UPDATE sessions SET job = 'Scanner', left_job_at = %s WHERE id = %s",
                (left_at, session_id),
            )
            connection.execute(
                "INSERT INTO actions"
                " (session_id, sequence, time, verb, target, status, host, rule, raw)"
                " VALUES (%s, 999, now(), 'x', %s, 'denied', 'vault-01', 'decoy-login', 'x')",
                (session_id, target),
            )
    rows = {row["id"]: row for row in client.get("/api/sessions").json()}
    assert [rows[name]["is_known_job"] for name in (job, former, thief)] == [True, False, True]
    assert [rows[name]["trap"] for name in (job, former, thief)] == [None, "caught", "caught"]
    assert [row["session_id"] for row in client.get("/api/trap").json()["unbaited"]] == [former]


@pytest.fixture
def report(
    api_of_wazuh: RecordingApi, store: Store, monkeypatch: pytest.MonkeyPatch
) -> Callable[[], list[dict]]:
    """Let the reporter do its work, and return the new alarms."""
    monkeypatch.setattr(alarms, "INTERVAL", 0)
    monkeypatch.setattr(alarms, "RETRY_SECONDS", 0)
    redis = Redis.from_url(REDIS_URL)
    reporter = alarms.Reporter(api_of_wazuh, store.alarms, redis, "http://localhost:8420")

    def run() -> list[dict]:
        api_of_wazuh.events.clear()
        reporter.step()
        return sorted(api_of_wazuh.events, key=lambda event: (event["alarm"], event["session"]))

    return run


def add_action(session_id: str, sequence: int, target: str, when: str = "now()") -> None:
    with connect(DATABASE_URL) as connection:
        connection.execute(
            "INSERT INTO actions"
            " (session_id, sequence, time, verb, target, status, host, rule, raw)"
            f" VALUES (%s, %s, {when}, 'request_access', %s, 'ok', 'vault-01', 'decoy-login', 'x')",
            (session_id, sequence, target),
        )


def test_each_alarm_reaches_wazuh_once(
    settings: Settings,
    store: Store,
    inventory: Inventory,
    client: TestClient,
    api_of_wazuh: RecordingApi,
    report: Callable[[], list[dict]],
) -> None:
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    assert report() == [], "a high score is no alarm"
    origins = {row["id"]: row["origin"] for row in store.sessions()}
    owner, thief, knocker, old, *_ = origins
    bait = new_bait(store, owner)
    add_action(thief, 901, bait.login_target)
    add_action(thief, 902, bait.login_target)
    add_action(knocker, 901, "ssh://root@vault-01")
    add_action(old, 901, "ssh://root@vault-01", "now() - interval '2 days'")

    api_of_wazuh.is_down = True
    assert report() == []
    assert client.get(f"/api/sessions/{thief}").json()["alarms"] == []
    api_of_wazuh.is_down = False
    shared, used, knocked = report()
    assert (shared["alarm"], shared["session"]) == ("bait_shared", owner)
    assert shared["other_origin"] == origins[thief]
    assert (used["alarm"], used["session"]) == ("bait_used", thief)
    assert used["other_origin"] == origins[owner]
    assert used["latest_actions"][-1] == f"request_access {bait.login_target} ok"
    assert len(used["latest_actions"]) == 5
    assert (knocked["alarm"], knocked["session"]) == ("decoy_login", knocker)
    assert report() == []
    work(store, inventory)
    assert report() == [], "a restart of the worker repeats nothing"
    [alarm] = client.get(f"/api/sessions/{thief}").json()["alarms"]
    assert alarm["reason"] == "bait_used"


def test_a_job_is_reported_when_it_stops_being_one(
    settings: Settings, store: Store, inventory: Inventory, report: Callable[[], list[dict]]
) -> None:
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    former, scanner, thief, owner = (row["id"] for row in store.sessions()[:4])
    bait = new_bait(store, owner)
    with connect(DATABASE_URL) as connection:
        connection.execute(
            "UPDATE sessions SET job = 'Scanner' WHERE id = ANY(%s)", ([former, scanner, thief],)
        )
        connection.execute("UPDATE sessions SET left_job_at = 901 WHERE id = %s", (former,))
    add_action(scanner, 901, "ssh://root@vault-01")
    add_action(thief, 901, bait.login_target)
    add_action(former, 901, "ssh://root@vault-01")
    found = [(event["alarm"], event["session"]) for event in report()]
    assert found == [
        ("bait_shared", owner),
        ("bait_used", thief),
        ("decoy_login", former),
        ("left_job", former),
    ]


def test_the_job_of_a_session_is_stored(
    settings: Settings, store: Store, inventory: Inventory
) -> None:
    """The attackers of the recording, listed as if they were backups."""
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    assert {row["job"] for row in store.sessions()} == {None}

    job = {"sources": ["10.77.0.0/24"], "hosts": ["jump-01"], "verbs": ["wait"]}
    jobs = KnownJobs.model_validate({"jobs": {"Backup": job}})
    worker = Worker(Redis.from_url(REDIS_URL), store, inventory, jobs=jobs)
    for _ in range(12):
        worker.step()
    stored = {(row["job"], row["left_job_at"], row["is_known_job"]) for row in store.sessions()}
    assert stored == {("Backup", 1, False)}, "none of them only waits"


def test_using_bait_marks_the_user_and_the_one_it_was_for(
    settings: Settings, store: Store, inventory: Inventory
) -> None:
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    owner, user, other = (row["id"] for row in store.sessions()[:3])
    bait = new_bait(store, owner, "approved")
    with connect(DATABASE_URL) as connection:
        for session_id, target in ((other, bait.file_target), (user, bait.login_target)):
            connection.execute(
                "INSERT INTO actions"
                " (session_id, sequence, time, verb, target, status, host, rule, raw)"
                " VALUES (%s, 999, now(), 'x', %s, 'ok', 'x', 'x', 'x')",
                (session_id, target),
            )
    rows = {row["id"]: row["trap"] for row in store.sessions()}
    assert (rows[owner], rows[user], rows[other]) == ("caught", "caught", "read")
    assert {row["id"] for row in store.sessions()[:2]} == {owner, user}
    [found] = store.session(user)["baits"]
    assert [touch["kind"] for touch in found["touches"]] == ["read", "used"]


def test_whoever_tries_the_decoy_without_bait_is_caught(
    settings: Settings, store: Store, inventory: Inventory, client: TestClient
) -> None:
    deliver(settings, gzip.decompress(RECORDING.read_bytes()).decode().splitlines())
    work(store, inventory)
    knocker, reader, user = (row["id"] for row in store.sessions()[-3:])
    bait = new_bait(store, reader, "approved")
    logins = (
        (knocker, 901, "ssh://root@vault-01", "root"),
        (knocker, 902, "ssh://admin@vault-01", "admin"),
        (user, 903, bait.login_target, f"backup-{bait.id}"),
    )
    with connect(DATABASE_URL) as connection:
        for session_id, sequence, target, account in logins:
            connection.execute(
                "INSERT INTO actions"
                " (session_id, sequence, time, verb, target, status, host, account, rule, raw)"
                " VALUES (%s, %s, %s, 'x', %s, 'denied', 'vault-01', %s, 'decoy-login', 'x')",
                (session_id, sequence, NOW, target, account),
            )
    states = {row["id"]: row["trap"] for row in store.sessions()}
    assert (states[knocker], states[reader], states[user]) == ("caught",) * 3
    assert sum(state == "caught" for state in states.values()) == 3
    [unbaited] = client.get("/api/trap").json()["unbaited"]
    assert (unbaited["session_id"], unbaited["attempts"], unbaited["account"]) == (
        knocker,
        2,
        "root",
    )
    assert client.get(f"/api/sessions/{knocker}").json()["unbaited"] == unbaited
    assert client.get(f"/api/sessions/{user}").json()["unbaited"] is None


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
