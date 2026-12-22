"""Scores attacker sessions while they happen."""

from __future__ import annotations

from mnemotrap.actions import Action, Verb
from mnemotrap.detector.features import FeatureState
from mnemotrap.detector.model import Model, Score

PREFIX = 25
"""Actions needed before the first score, from the paper. Recalibrated later."""


class SessionScorer:
    def __init__(self, model: Model | None = None, prefix: int = PREFIX) -> None:
        self._model = model or Model.load()
        self._prefix = prefix
        self._states: dict[str, FeatureState] = {}
        self.latest: dict[str, Score] = {}
        """The current score of every session that has one."""

    def add(self, session: str, action: Action) -> Score | None:
        """Score the session after an action, or None while it is too short.

        Pauses are left out: the paper's agents chose to wait, while a pause on
        a real host is only silence. See decision 13.
        """
        state = self._states.setdefault(session, FeatureState())
        if action.verb is Verb.WAIT:
            return None
        state.add(state.count + 1, action.verb, action.target, action.status)
        if state.count < self._prefix:
            return None
        score = self.latest[session] = self._model.score(state.values())
        return score
