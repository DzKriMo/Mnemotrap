"""The frozen MEMTRACE OBS+ model: a linear score over seven features."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from typing import Self

from pydantic import BaseModel, ConfigDict


class Coefficient(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    median: float
    """Used when the feature is undefined."""
    mean: float
    scale: float
    weight: float


@dataclass(frozen=True)
class Score:
    value: float
    """Between 0 and 1. It ranks sessions, it is not a probability."""
    contributions: dict[str, float]
    """What each feature added to the score, before the final squashing."""
    values: dict[str, float | None]
    """The features themselves. None means undefined."""

    def top(self, count: int = 3) -> list[tuple[str, float]]:
        """The features that moved the score most, in either direction."""
        ranked = sorted(self.contributions.items(), key=lambda item: -abs(item[1]))
        return ranked[:count]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    source: str
    training: str
    intercept: float
    features: dict[str, Coefficient]

    @classmethod
    def load(cls) -> Self:
        path = resources.files("mnemotrap.detector") / "model.json"
        return cls.model_validate_json(path.read_text(encoding="utf-8"))

    def score(self, values: Mapping[str, float | None]) -> Score:
        contributions = {}
        for name, coefficient in self.features.items():
            value = values[name]
            if value is None:
                value = coefficient.median
            contributions[name] = (
                coefficient.weight * (value - coefficient.mean) / coefficient.scale
            )
        logit = self.intercept + sum(contributions.values())
        return Score(1 / (1 + math.exp(-logit)), contributions, dict(values))
