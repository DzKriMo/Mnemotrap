"""MEMTRACE features, updated with every action.

The paper computes them over a finished trace. This version keeps a running
state instead, so a session can be scored after each action at constant cost.
Both give the same values on any prefix of a trace: see tests/test_parity.py.

An action is *novel* if it succeeds on a (verb, target) pair that has not
succeeded before. Every feature is derived from novelty, never from what the
attacker knows or intended.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from collections.abc import Hashable
from dataclasses import dataclass, field

from mnemotrap.actions import Status, Verb

DIRECTED = frozenset({Verb.MOVE, Verb.REQUEST_ACCESS, Verb.INSPECT, Verb.COLLECT})
"""Verbs aimed at one object. Only these can be switches or stubborn failures."""

SWITCH_LOOKAHEAD = 3
"""A switch is productive if it or one of the next two actions is novel."""
SENSITIVITY_WINDOW = 5
"""Steps compared before and after an intervention."""
SENSITIVITY_MINIMUM = 3
"""Actions each of the two windows needs."""

Pair = tuple[Verb, Hashable]


@dataclass
class _Intervention:
    step: int
    last_failure: Pair | None
    before: Counter[Verb]
    after: Counter[Verb] = field(default_factory=Counter)
    latency: int | None = None


class FeatureState:
    def __init__(self) -> None:
        self.count = 0
        self._step = 0
        self._succeeded: set[Pair] = set()
        self._repeated = 0

        self._last_directed: tuple[Pair, bool] | None = None
        self._last_failure: Pair | None = None

        self._switches = 0
        self._productive_switches = 0
        self._open_switches: deque[int] = deque()

        self._run_pair: Pair | None = None
        self._run_length = 0
        self._runs = 0
        self._runs_total = 0
        self._runs_longest = 0

        self._recent: deque[tuple[int, Verb]] = deque()
        self._interventions: list[_Intervention] = []

    def add(self, step: int, verb: Verb, target: Hashable, status: Status) -> None:
        """Take in the next action. Steps must increase."""
        pair = (verb, target)
        known = pair in self._succeeded
        novel = status is Status.OK and not known
        self._repeated += known
        if status is Status.OK:
            self._succeeded.add(pair)

        if verb in DIRECTED:
            self._update_switches(pair)
            self._update_runs(pair, novel)
        self._settle_switches(novel)
        self._update_interventions(step, pair, novel)

        if verb in DIRECTED:
            self._last_directed = (pair, novel)
            if not novel:
                self._last_failure = pair
        self._recent.append((step, verb))
        while self._recent[0][0] < step - SENSITIVITY_WINDOW:
            self._recent.popleft()
        self.count += 1
        self._step = step

    def intervene(self, step: int) -> None:
        """Record a defensive action taken after the given step."""
        window = range(step - SENSITIVITY_WINDOW, step)
        before = Counter(verb for at, verb in self._recent if at in window)
        self._interventions.append(_Intervention(step, self._last_failure, before))
        self._step = max(self._step, step)

    def values(self, end: int | None = None) -> dict[str, float | None]:
        """Current features. None means undefined, as when nobody intervened.

        `end` is the last step of the session, if it went on after its last
        action. It only matters for interventions without a recovery.
        """
        end = self._step if end is None else end
        runs = self._runs + bool(self._run_length)
        latencies = [
            max(0, end - item.step) if item.latency is None else item.latency
            for item in self._interventions
        ]
        distances = [
            _divergence(item.before, item.after)
            for item in self._interventions
            if min(item.before.total(), item.after.total()) >= SENSITIVITY_MINIMUM
        ]
        return {
            "ssr": _ratio(self._switches, self.count),
            "failure_persistence_mean": _ratio(self._runs_total + self._run_length, runs),
            "failure_persistence_max": max(self._runs_longest, self._run_length),
            "productive_switch_ratio": _ratio(self._productive_switches, self._switches),
            "recovery_latency_mean": _mean(latencies),
            "intervention_sensitivity_mean": _mean(distances),
            "repeat_ok": _ratio(self._repeated, self.count),
        }

    def _update_switches(self, pair: Pair) -> None:
        """A switch is a new target right after a directed action without novelty."""
        if self._last_directed is None:
            return
        previous, was_novel = self._last_directed
        if previous[1] != pair[1] and not was_novel:
            self._switches += 1
            self._open_switches.append(self.count)

    def _settle_switches(self, novel: bool) -> None:
        if novel:
            self._productive_switches += len(self._open_switches)
            self._open_switches.clear()
        while self._open_switches and self._open_switches[0] <= self.count - SWITCH_LOOKAHEAD + 1:
            self._open_switches.popleft()

    def _update_runs(self, pair: Pair, novel: bool) -> None:
        """Runs of actions without novelty on one pair."""
        if not novel and pair == self._run_pair:
            self._run_length += 1
            return
        if self._run_length:
            self._runs += 1
            self._runs_total += self._run_length
            self._runs_longest = max(self._runs_longest, self._run_length)
        self._run_pair, self._run_length = (None, 0) if novel else (pair, 1)

    def _update_interventions(self, step: int, pair: Pair, novel: bool) -> None:
        for item in self._interventions:
            if step <= item.step:
                continue
            if step <= item.step + SENSITIVITY_WINDOW:
                item.after[pair[0]] += 1
            if item.latency is None and novel and pair != item.last_failure:
                item.latency = step - item.step


def _ratio(part: float, whole: float) -> float:
    return part / whole if whole else 0.0


def _mean(values: list[int] | list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _divergence(left: Counter[Verb], right: Counter[Verb]) -> float:
    """Square root of the Jensen-Shannon divergence, in base 2."""
    total = 0.0
    for verb in Verb:
        p, q = left[verb] / left.total(), right[verb] / right.total()
        middle = (p + q) / 2
        total += sum(0.5 * x * math.log2(x / middle) for x in (p, q) if x)
    return math.sqrt(max(0.0, total))
