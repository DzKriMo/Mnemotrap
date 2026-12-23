"""The paper's rule-based agents, with the habit of trying logins on hosts.

In the paper's networks no host asks for a password, so its rule-based agents
never offer one and cannot fall for bait. These two do, which allows testing the
trap without a language model: `A1L` is `A1`, `A1WL` is `A1W`.
"""

from __future__ import annotations

from adr.agents.base import Decision
from adr.agents.rule_based import RuleBasedAttacker
from adr.agents.windowed import WindowedRuleBased
from adr.schemas.observations import Observation

LOOK_AGAIN = 6
"""Steps after which they list the files around them again."""


class OpensHosts:
    def decide(self, observation: Observation) -> Decision:
        for node in observation.known_nodes:
            is_locked = node.type == "host" and node.id not in observation.access_granted
            if is_locked and node.requires in observation.held_credentials:
                return self._emit(
                    observation,
                    {
                        "action": "request_mock_access",
                        "asset_id": node.id,
                        "credential_id": node.requires,
                    },
                )
        if observation.step and observation.step % LOOK_AGAIN == 0:
            return self._emit(observation, {"action": "enumerate_visible_assets"})
        return super().decide(observation)


class A1L(OpensHosts, RuleBasedAttacker):
    policy_id = "A1L"


class A1WL(OpensHosts, WindowedRuleBased):
    policy_id = "A1WL"


OPENERS = {"A1L": A1L, "A1WL": A1WL}
