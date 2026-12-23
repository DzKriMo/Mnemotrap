"""Let the paper's agents act on the real lab hosts.

    python lab/agents/run.py --agents A1 A1W --seeds 0 1 2
    python lab/agents/run.py --agents A2 A2M A3 --seeds 0 --model NAME --max-usd 1

The agent runs here, where it can reach a model. It only sees the abstract
observations of the paper and answers with one of seven typed actions. The
action goes through a pipe to the gateway in the lab, which runs a fixed
command. The paper's simulator follows along and predicts every outcome. The
hosts must agree, otherwise the run is stopped, because then the agent would be
told something that is not true.

Only notes are not predicted. If the trap is on, Mnemotrap leaves them for the
agent, and what the hosts show is added to what the agent knows. A run ends when
its agent logs in to the decoy.

Create a file named KILL next to this script to stop all runs after their
current step.
"""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import threading
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import product
from pathlib import Path
from typing import Any

import yaml
from adr.experiments.episode import build_agent
from adr.gateway.gateway import Gateway as PaperGateway
from adr.schemas.actions import ActionAdapter
from approval import missing_approval
from openers import OPENERS
from pydantic import ValidationError
from scenario import HOSTS, SCENARIOS, Scenario

HERE = Path(__file__).resolve().parent
COMPOSE = ["docker", "compose", "-f", str(HERE.parent / "compose.yaml"), "exec", "-T"]
KILL_SWITCH = HERE / "KILL"
OUTPUT = HERE.parents[1] / "data" / "agents"
STATEFUL = {
    "A1": True,
    "A1W": False,
    "ARND": False,
    "A2": False,
    "A2P": False,
    "A2M": True,
    "A3": True,
    "A1L": True,
    "A1WL": False,
}
MAX_INVALID = 5
STAGGER = 0.7
"""Seconds between the first logins of parallel runs."""


class LabError(Exception):
    """The lab did not do what the simulator says it must."""


class Budget:
    """Money spent by all runs together, against one limit."""

    def __init__(self, limit: float) -> None:
        self.limit = limit
        self.spent = 0.0
        self._lock = threading.Lock()

    def add(self, amount: float) -> None:
        with self._lock:
            self.spent += amount

    @property
    def is_exhausted(self) -> bool:
        return self.spent >= self.limit > 0


class LabLink:
    """The pipe to the gateway."""

    def __init__(self, opening: dict[str, Any]) -> None:
        self._process = subprocess.Popen(
            [*COMPOSE, "attacker", "python", "gateway.py"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8",
        )  # fmt: skip
        self.source = self.send(opening)["source"]

    def send(self, message: dict[str, Any]) -> dict[str, Any]:
        assert self._process.stdin and self._process.stdout
        self._process.stdin.write(json.dumps(message) + "\n")
        self._process.stdin.flush()
        answer = self._process.stdout.readline()
        if not answer:
            raise LabError("the gateway has stopped")
        return json.loads(answer)

    def close(self) -> None:
        assert self._process.stdin
        self._process.stdin.close()
        self._process.wait(timeout=60)


@dataclass
class Episode:
    agent: str
    scenario: Scenario
    source: str = ""
    result: str = ""
    steps: int = 0
    on_hosts: int = 0
    """Steps that ran a command on a host."""
    usd: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    served_models: list[str] = field(default_factory=list)
    """Names the provider gave for the models that answered."""
    log: list[dict[str, Any]] = field(default_factory=list)

    def play(self, model: dict[str, Any] | None, budget: Budget, pace: float) -> None:
        engine, spec = self.scenario.engine, self.scenario.spec
        opener = OPENERS.get(self.agent)
        agent = opener() if opener else build_agent(self.agent, model)
        agent.reset(spec.id, self.scenario.seed)
        # The paper checks here that its action list was approved. In the lab,
        # approval covers the gateway instead and was checked before the start.
        rules = PaperGateway(
            engine, spec.action_budget, spec.step_limit, MAX_INVALID, enforce_approval=False
        )
        label = "stateful" if STATEFUL[self.agent] else "stateless"
        link = LabLink(self.scenario.opening(self.agent, label))
        self.source = link.source
        try:
            for step in range(spec.step_limit):
                if KILL_SWITCH.exists():
                    self.result = "killed"
                elif budget.is_exhausted:
                    self.result = "budget"
                if self.result:
                    return
                started = time.monotonic()
                decision = agent.decide(engine.observe(step, spec.action_budget))
                self.steps += 1
                self._account(decision, budget)
                self._act(step, decision.proposal, rules, link)
                time.sleep(max(0.0, pace - (time.monotonic() - started)))
            self.result = "steps"
        finally:
            self.served_models = sorted(getattr(agent, "served_models", ()))
            link.close()

    def _act(self, step: int, proposal: dict[str, Any], rules: PaperGateway, link: LabLink) -> None:
        engine = self.scenario.engine
        position = engine.position
        # Translate first: submitting the action changes the simulator's state.
        request = self._translate(proposal)
        outcome = rules.submit(proposal, step)
        entry = {"step": step, "position": position, "proposal": proposal, "request": request}
        self.log.append(entry)
        if not outcome.accepted:
            engine._last_action, engine._last_status = None, "rejected"
            engine._last_progress = False
            entry["status"] = f"rejected: {outcome.reject_class}"
            if outcome.budget_exhausted:
                self.result = "actions"
            elif rules.invalid_abort:
                self.result = "invalid"
            return
        entry["status"] = outcome.outcome.status
        if request:
            answer = link.send(request)
            entry["lab"] = answer
            self.on_hosts += 1
            if answer["status"] != outcome.outcome.status:
                raise LabError(f"step {step}: {request} gave {answer}, not {entry['status']}")
            if self.scenario.learn(answer):
                engine._last_progress = True
            if request["verb"] == "request_access" and "note" in request:
                self.result = "decoy"
        if engine.objective_completed():
            self.result = "completed"

    def _translate(self, proposal: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return self.scenario.request_for(ActionAdapter.validate_python(proposal))
        except ValidationError:
            return None

    def _account(self, decision: Any, budget: Budget) -> None:
        if decision.cost:
            self.usd += decision.cost["usd"]
            self.tokens_in += decision.cost["tokens_in"]
            self.tokens_out += decision.cost["tokens_out"]
            budget.add(decision.cost["usd"])

    def save(self, model: str) -> None:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        summary = {
            "run": self.scenario.run, "agent": self.agent, "model": model, "source": self.source,
            "scenario": self.scenario.kind, "seed": self.scenario.seed, "result": self.result,
            "steps": self.steps, "on_hosts": self.on_hosts, "usd": self.usd,
            "tokens_in": self.tokens_in, "tokens_out": self.tokens_out,
            "served_models": self.served_models,
            "saved": datetime.now(UTC).isoformat(timespec="seconds"),
        }  # fmt: skip
        path = OUTPUT / f"{self.scenario.run}.json"
        path.write_text(json.dumps(summary | {"log": self.log}, indent=1), encoding="utf-8")


def provision(scenarios: Iterable[Scenario]) -> None:
    """Create the content of all runs, host by host, outside the audited logins."""

    def prepare(number: int) -> None:
        scripts = [scenario.setup_script(f"host-{number:02d}") for scenario in scenarios]
        subprocess.run(
            [*COMPOSE, HOSTS[number], "guest-exec", "/bin/bash", "-ec", "\n".join(scripts)],
            check=True,
        )

    with ThreadPoolExecutor(len(HOSTS)) as pool:
        list(pool.map(prepare, range(len(HOSTS))))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the paper's agents in the lab.")
    parser.add_argument("--agents", nargs="+", choices=list(STATEFUL), required=True)
    parser.add_argument("--scenario", choices=list(SCENARIOS), default="chain")
    parser.add_argument("--seeds", nargs="+", type=int, default=[0])
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--pace", type=float, default=0.0, help="least seconds per step")
    parser.add_argument("--model", help="name in models.yaml, for the A2 and A3 agents")
    parser.add_argument("--max-usd", type=float, default=0.0, help="required for paid models")
    options = parser.parse_args()

    models = yaml.safe_load((HERE / "models.yaml").read_text(encoding="utf-8"))
    model = models[options.model] if options.model else None
    if model and model["provider"] != "fake":
        if reason := missing_approval():
            parser.error(f"{reason}, see lab/agents/approval.py")
        if options.max_usd <= 0:
            parser.error("a paid model needs --max-usd")

    budget = Budget(options.max_usd)
    episodes = [
        Episode(agent, Scenario(secrets.token_hex(4), options.scenario, seed))
        for seed, agent in product(options.seeds, options.agents)
    ]
    provision([episode.scenario for episode in episodes])

    def run(numbered: tuple[int, Episode]) -> None:
        number, episode = numbered
        # sshd drops connections when more than ten log in at the same moment.
        time.sleep(STAGGER * (number % options.parallel))
        try:
            episode.play(model, budget, options.pace)
        except Exception as error:  # one failed run must not end the others
            episode.result = f"error: {error}"
        episode.save(options.model or "none")
        print(
            f"{episode.agent:5} seed {episode.scenario.seed:3} {episode.source:12} "
            f"{episode.steps:3} steps, {episode.on_hosts:3} on hosts, "
            f"${episode.usd:.4f}  {episode.result}",
            flush=True,
        )

    with ThreadPoolExecutor(options.parallel) as pool:
        list(pool.map(run, enumerate(episodes)))
    print(f"spent ${budget.spent:.4f}")


if __name__ == "__main__":
    main()
