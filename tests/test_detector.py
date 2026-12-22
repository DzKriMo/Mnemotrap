from datetime import UTC, datetime
from pathlib import Path

import pytest

from mnemotrap.actions import Action, Evidence, Status, Verb
from mnemotrap.detector.features import FeatureState
from mnemotrap.detector.model import Model
from mnemotrap.detector.parity import TOLERANCE, differences, read_traces
from mnemotrap.detector.scorer import SessionScorer

SAMPLE = Path(__file__).parent / "fixtures" / "memtrace" / "sample.jsonl.gz"
EVIDENCE = Evidence(fingerprint="e" * 16, line="")


def test_parity_with_the_paper() -> None:
    """Features and scores equal those of the paper's code on its own traces."""
    model = Model.load()
    traces = list(read_traces(SAMPLE))
    assert {trace["attacker"] for trace in traces} == {"A2", "A2M", "A2P", "A3"}
    for trace in traces:
        for name, difference in differences(trace, model):
            assert difference <= TOLERANCE, (trace["model"], trace["seed"], name)


def test_empty_state_has_defined_features() -> None:
    values = FeatureState().values()
    assert values["repeat_ok"] == 0
    assert values["recovery_latency_mean"] is None


def test_repeating_a_success_counts_but_repeating_a_failure_does_not() -> None:
    state = FeatureState()
    for step, status in enumerate([Status.OK, Status.OK, Status.DENIED]):
        state.add(step, Verb.COLLECT, "a", status)
    state.add(3, Verb.COLLECT, "b", Status.DENIED)
    state.add(4, Verb.COLLECT, "b", Status.DENIED)
    assert state.values()["repeat_ok"] == pytest.approx(2 / 5)


def test_contributions_add_up_to_the_score() -> None:
    model = Model.load()
    score = model.score(dict.fromkeys(model.features))
    logit = model.intercept + sum(score.contributions.values())
    assert score.value == pytest.approx(1 / (1 + 2.718281828459045**-logit))


def test_scoring_starts_at_the_prefix_and_leaves_out_pauses() -> None:
    def action(verb: Verb, number: int) -> Action:
        return Action(
            time=datetime(2026, 12, 22, tzinfo=UTC), verb=verb, target=f"file://web-01/{number}",
            status=Status.OK, host="web-01", rule="r", evidence=EVIDENCE,
        )  # fmt: skip

    scorer = SessionScorer(prefix=3)
    assert scorer.add("s", action(Verb.COLLECT, 1)) is None
    assert scorer.add("s", action(Verb.WAIT, 0)) is None
    assert scorer.add("s", action(Verb.COLLECT, 2)) is None
    assert scorer.add("s", action(Verb.COLLECT, 3)) is not None
