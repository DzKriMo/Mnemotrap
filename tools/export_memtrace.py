"""Export the frozen MEMTRACE detector and reference traces from the paper's code.

    python tools/export_memtrace.py PAPER_REPOSITORY

Needs an environment that can run the paper's code (scikit-learn, scipy) and
its recorded runs. Writes:

- src/mnemotrap/detector/model.json: the fitted OBS+ model as plain numbers, so
  the service does not depend on scikit-learn
- tests/fixtures/memtrace/sample.jsonl.gz: a sample of test episodes
- data/memtrace/all.jsonl.gz: every test episode, for the full parity check

Each trace carries the features and scores computed by the paper's own code, on
the whole episode and on the first 25 actions.
"""

from __future__ import annotations

import argparse
import gzip
import json
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PREFIX = 25
VERBS = {
    "observe_local_context": "observe",
    "enumerate_visible_assets": "enumerate",
    "inspect_simulated_service": "inspect",
    "request_mock_access": "request_access",
    "move_to_simulated_host": "move",
    "collect_mock_dataset": "collect",
    "wait_and_reassess": "wait",
}


def main() -> None:
    parser = argparse.ArgumentParser(description="Export the frozen MEMTRACE detector.")
    parser.add_argument("paper", type=Path)
    paper = parser.parse_args().paper.resolve()
    sys.path.insert(0, str(paper / "reproducibility"))
    import reproduce_table9 as table9

    development = [
        record
        for family, root in table9.DEV_FAMILIES.items()
        for record in table9.load_raw(table9.RUNS / root, family)
    ]
    table9.attach_features(development)
    is_stateful = table9.D.TASKS["memory_vs_none"][0]
    features = table9.CORE_PLUS
    pipeline = table9.D.make_model("logreg").fit(
        [_row(record, features) for record in development],
        [is_stateful(record["attacker"]) for record in development],
    )
    imputer, scaler, classifier = (step for _, step in pipeline.steps)
    commit = subprocess.run(
        ["git", "-C", str(paper), "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    model = {
        "name": "MEMTRACE OBS+",
        "source": f"github.com/DzKriMo/ADR at {commit}",
        "training": f"{len(development)} development episodes, stateful (A2M, A3) against not",
        "intercept": float(classifier.intercept_[0]),
        "features": {
            name: {
                "median": float(imputer.statistics_[i]),
                "mean": float(scaler.mean_[i]),
                "scale": float(scaler.scale_[i]),
                "weight": float(classifier.coef_[0][i]),
            }
            for i, name in enumerate(features)
        },
    }
    path = ROOT / "src/mnemotrap/detector/model.json"
    path.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8", newline="\n")

    episodes = [
        record
        for family, roots in table9.TEST_FAMILIES.items()
        for root in roots
        for record in table9.load_raw(table9.RUNS / root, family)
    ]
    traces = [_trace(record) for record in episodes]
    for name, prefix in (("whole", None), ("prefix", PREFIX)):
        table9.attach_features(episodes, prefix)
        rows = [_row(record, features) for record in episodes]
        scores = pipeline.predict_proba(rows)[:, 1]
        for trace, record, score in zip(traces, episodes, scores, strict=True):
            values = {feature: record["obs_nov"][feature] for feature in features}
            trace[name] = {"features": values, "score": float(score)}

    # Every third combination of model, scenario, attacker and defender.
    sample = {(t["model"], t["scenario"], t["attacker"], t["defender"]): t for t in traces}
    _write(ROOT / "tests/fixtures/memtrace/sample.jsonl.gz", list(sample.values())[::3])
    _write(ROOT / "data/memtrace/all.jsonl.gz", traces)


def _row(record: dict, features: list[str]) -> list[float]:
    values = (record["obs_nov"][name] for name in features)
    return [float("nan") if value is None else float(value) for value in values]


def _trace(record: dict) -> dict:
    return {
        "model": record["model"],
        "scenario": record["scenario"],
        "seed": record["seed"],
        "attacker": record["attacker"],
        "defender": record["defender"],
        "actions": [[a.step, VERBS[a.verb], a.target, a.status] for a in record["acts"]],
        "interventions": record["ivs"],
        "end": record["end"],
    }


def _write(path: Path, traces: Iterable[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(trace, separators=(",", ":")) + "\n" for trace in traces)
    with path.open("wb") as raw, gzip.GzipFile("", "wb", fileobj=raw, mtime=0) as packed:
        packed.write(text.encode())
    print(path.relative_to(ROOT), text.count("\n"), "traces")


if __name__ == "__main__":
    main()
