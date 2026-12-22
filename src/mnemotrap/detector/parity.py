"""Check the streaming detector against scores from the paper's own code.

    python -m mnemotrap.detector.parity data/memtrace/all.jsonl.gz

The traces come from tools/export_memtrace.py.
"""

from __future__ import annotations

import argparse
import gzip
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mnemotrap.actions import Status, Verb
from mnemotrap.detector.features import FeatureState
from mnemotrap.detector.model import Model

PREFIX = 25
TOLERANCE = 1e-9
"""Rounding differs in the last digits because sums run in another order."""

Trace = dict[str, Any]
STATUSES = {status.value: status for status in Status} | {"transient_error": Status.ERROR}


def read_traces(path: Path) -> Iterator[Trace]:
    with gzip.open(path, "rt", encoding="utf-8") as lines:
        yield from map(json.loads, lines)


def replay(trace: Trace, limit: int | None = None) -> dict[str, float | None]:
    """Stream a trace action by action, as live events would arrive."""
    state = FeatureState()
    waiting = list(trace["interventions"])
    actions = trace["actions"][:limit]
    for step, verb, target, status in actions:
        while waiting and waiting[0] < step:
            state.intervene(waiting.pop(0))
        state.add(step, Verb(verb), target, STATUSES[status])
    last = actions[-1][0] if limit else trace["end"]
    for step in waiting:
        if step <= last:
            state.intervene(step)
    return state.values(end=last)


def differences(trace: Trace, model: Model) -> Iterator[tuple[str, float]]:
    """Every compared value and how far it is from the reference."""
    for name, limit in (("whole", None), ("prefix", PREFIX)):
        expected = trace[name]
        values = replay(trace, limit)
        for feature, reference in expected["features"].items():
            value = values[feature]
            if (value is None) != (reference is None):
                yield f"{name}/{feature}", float("inf")
            elif value is not None:
                yield f"{name}/{feature}", abs(value - reference)
        yield f"{name}/score", abs(model.score(values).value - expected["score"])


def main() -> None:
    parser = argparse.ArgumentParser(prog="mnemotrap.detector.parity")
    parser.add_argument("traces", type=Path)
    model = Model.load()
    worst: dict[str, float] = {}
    count = failed = 0
    for trace in read_traces(parser.parse_args().traces):
        count += 1
        found = dict(differences(trace, model))
        failed += max(found.values()) > TOLERANCE
        for name, difference in found.items():
            worst[name] = max(worst.get(name, 0.0), difference)
    print(f"{count} traces, {failed} differ by more than {TOLERANCE}")
    for name, difference in worst.items():
        print(f"  {name:40} {difference:.1e}")
    raise SystemExit(bool(failed))


if __name__ == "__main__":
    main()
