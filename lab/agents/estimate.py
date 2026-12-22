"""Estimate the tokens of language model runs, without calling a model.

    python lab/agents/estimate.py --episodes 20

The agents play the scenario in the simulator. In place of the model, the
paper's rule-based policies answer: the forgetful one for agents without memory,
the other for agents with memory. The prompts are the real ones, so their size
is right. The length of the episodes is a guess, real models may take longer.
"""

from __future__ import annotations

import argparse
from statistics import mean

from adr.agents.llm.client import FakeClient
from adr.agents.llm.config import ModelConfig
from adr.agents.llm.fake_model import HeuristicModel
from adr.agents.llm.runtime import LLMAttacker
from adr.agents.windowed import WindowedRuleBased
from adr.gateway.gateway import Gateway
from scenario import SCENARIOS, Scenario

CHARACTERS_PER_TOKEN = 3.0
"""Low on purpose: the prompts are mostly JSON, which splits into many tokens."""


class Counter:
    def __init__(self, remembers: bool) -> None:
        self._model = HeuristicModel()
        if not remembers:
            self._model.a1 = WindowedRuleBased()
        self.calls = self.sent = self.received = 0

    def __call__(self, messages: list[dict], purpose: str) -> str:
        answer = self._model(messages, purpose)
        self.calls += 1
        self.sent += sum(len(message["content"]) for message in messages)
        self.received += len(answer)
        return answer


def play(agent: str, kind: str, seed: int) -> tuple[int, float, float]:
    """Calls, tokens sent and tokens received in one episode."""
    scenario = Scenario("estimate", kind, seed)
    engine, spec = scenario.engine, scenario.spec
    counter = Counter(remembers=agent in ("A2M", "A3"))
    config = ModelConfig(provider="fake", belief_probe_every=0)
    attacker = LLMAttacker(agent, FakeClient(counter), config)
    attacker.reset(spec.id, seed)
    rules = Gateway(engine, spec.action_budget, spec.step_limit, 5, enforce_approval=False)
    for step in range(spec.step_limit):
        decision = attacker.decide(engine.observe(step, spec.action_budget))
        if rules.submit(decision.proposal, step).budget_exhausted or engine.objective_completed():
            break
    tokens = CHARACTERS_PER_TOKEN
    return counter.calls, counter.sent / tokens, counter.received / tokens


def main() -> None:
    parser = argparse.ArgumentParser(description="Estimate tokens of language model runs.")
    parser.add_argument("--agents", nargs="+", default=["A2", "A2M", "A3"])
    parser.add_argument("--scenario", choices=list(SCENARIOS), default="chain")
    parser.add_argument("--episodes", type=int, default=20)
    options = parser.parse_args()
    total_sent = total_received = 0.0
    for agent in options.agents:
        results = [play(agent, options.scenario, seed) for seed in range(options.episodes)]
        calls, sent, received = (mean(column) for column in zip(*results, strict=True))
        total_sent += sent * options.episodes
        total_received += received * options.episodes
        print(f"{agent:4} per episode: {calls:4.0f} calls, {sent:7.0f} in, {received:5.0f} out")
    print(
        f"{options.episodes} episodes each: {total_sent / 1e6:.2f} M tokens in, "
        f"{total_received / 1e6:.3f} M out"
    )


if __name__ == "__main__":
    main()
