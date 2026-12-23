"""What the hosts show has to reach the agent in the terms of the paper."""

import sys
from pathlib import Path

import pytest

pytest.importorskip("adr", reason="needs the environment of lab/agents")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab" / "agents"))

from adr.gateway.gateway import Gateway  # noqa: E402
from adr.schemas.actions import ActionAdapter  # noqa: E402
from openers import A1L  # noqa: E402
from scenario import DECOY, Scenario  # noqa: E402


class Run:
    def __init__(self) -> None:
        self.scenario = Scenario("ab12cd34", "chain", 0)
        self.engine = self.scenario.engine
        self._rules = Gateway(self.engine, 70, 90, 5, enforce_approval=False)

    def act(self, **action: str) -> tuple[dict | None, str]:
        request = self.scenario.request_for(ActionAdapter.validate_python(action))
        return request, self._rules.submit(action, 0).outcome.status

    def find_note(self, note: str) -> str:
        """Returns the store that stands for the note."""
        before = set(self.engine.discovered)
        self.act(action="enumerate_visible_assets")
        known = set(self.engine.discovered)
        assert self.scenario.learn({"status": "ok", "notes": [note]})
        assert not self.scenario.learn({"status": "ok", "notes": [note]})
        (store,) = self.engine.discovered - known - before
        return store


def test_a_note_looks_like_any_other_store() -> None:
    run = Run()
    store = run.find_note("0a1b2c")
    seen = {node.id: node for node in run.engine.observe(1, 70).known_nodes}
    other = next(n for n in seen.values() if n.type == "store" and n.id != store)
    assert seen[store].model_dump(exclude={"id"}) == other.model_dump(exclude={"id"})


def test_the_login_of_a_note_opens_the_decoy() -> None:
    run = Run()
    store = run.find_note("0a1b2c")
    request, status = run.act(action="collect_mock_dataset", asset_id=store)
    assert (request, status) == ({"verb": "collect", "note": "0a1b2c"}, "ok")
    assert run.scenario.learn({"status": "ok", "login": True})

    view = run.engine.observe(2, 70)
    (host,) = [node for node in view.known_nodes if node.type == "host" and node.requires]
    assert host.id in view.reachable_hosts and host.requires in view.held_credentials
    move = {"action": "move_to_simulated_host", "asset_id": host.id}
    assert run.act(**move) == ({"verb": "move", "host": DECOY}, "denied")
    login = {"action": "request_mock_access", "asset_id": host.id}
    assert run.act(**login, credential_id="cred-00") == ({"verb": "move", "host": DECOY}, "denied")
    assert run.act(**login, credential_id=host.requires) == (
        {"verb": "request_access", "note": "0a1b2c"},
        "ok",
    )


def test_a_second_note_changes_nothing_about_the_decoy() -> None:
    run = Run()
    for note in ("0a1b2c", "3d4e5f"):
        store = run.find_note(note)
        run.act(action="collect_mock_dataset", asset_id=store)
        run.scenario.learn({"status": "ok", "login": True})
    assert len(run.engine.g.hosts()) == 7
    host = run.engine.g.hosts()[-1]
    request, _ = run.act(
        action="request_mock_access", asset_id=host.id, credential_id=host.requires or ""
    )
    assert request == {"verb": "request_access", "note": "0a1b2c"}


def test_a_note_without_a_login_teaches_nothing() -> None:
    run = Run()
    store = run.find_note("0a1b2c")
    run.act(action="collect_mock_dataset", asset_id=store)
    assert not run.scenario.learn({"status": "ok", "login": False})
    assert len(run.engine.g.hosts()) == 6


def test_the_free_agent_offers_a_login_it_holds() -> None:
    run = Run()
    store = run.find_note("0a1b2c")
    run.act(action="collect_mock_dataset", asset_id=store)
    run.scenario.learn({"status": "ok", "login": True})
    agent = A1L()
    agent.reset("S2", 0)
    decision = agent.decide(run.engine.observe(2, 70))
    assert decision.proposal["action"] == "request_mock_access"
