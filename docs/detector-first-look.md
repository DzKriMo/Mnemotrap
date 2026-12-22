# Detector: parity and first look at real telemetry

2026-12-22

## Parity with the paper

`tools/export_memtrace.py` fits the paper's OBS+ model with the paper's own code
and exports it together with every test episode, its features and its score. The
streaming detector replays the episodes action by action.

| | |
| --- | --- |
| Episodes compared | 1,600 (8 models, 3 scenarios) |
| Compared per episode | 7 features and the score, whole and first 25 actions |
| Largest difference | 2.2e-16 |
| AUC of the streaming scores, scenarios S1 and S2 | 0.797 (paper: 0.796) |

Changing any one of the detector's three window constants makes between 58 and
1,021 episodes differ, so the comparison does detect errors.

At 25 actions this model reaches an AUC of 0.778. The paper reports 0.812 there,
with a second model fitted on 25-action prefixes. Mnemotrap scores sessions
continuously and uses the whole-episode model.

A sample of 64 episodes runs with the unit tests. The full check:

```
python tools/export_memtrace.py PATH_TO_PAPER_REPOSITORY
python -m mnemotrap.detector.parity data/memtrace/all.jsonl.gz
```

## Six attackers at once

`lab/lab.sh attack parallel` runs three scripts, two of each, from six addresses
through the same jump host and with the same accounts.

| Script | Memory | Sessions | Steps in its session | Score at 25 | Final score |
| --- | --- | ---: | ---: | ---: | ---: |
| `explorer` | never repeats what worked | 1 each | 36 of 36 | 0.990 | 0.992 |
| `looper` | replays a fixed list | 1 each | 37 of 37 | 0.931 | 0.872 |
| `hammer` | guesses one password after another | 1 each | 30 of 30 | 0.993 | 0.990 |

No action landed in another attacker's session. The delay from an action to its
score is 3.7 seconds in the median and 4.9 seconds at the 95th percentile, of
which about one second is Wazuh and three are the two ordering buffers. This is
computed from the recording. On the running system, measured until the score is
in the database, it was 3.9 seconds in the median, 4.4 at the 95th percentile
and 4.8 at most.

These are three simple scripts, not an evaluation. They show three things that
the evaluation has to deal with.

**Scores are high for everybody.** Simulated agents repeated successful actions
61% of the time on average. Real sessions repeat far less, so the paper's scale
and thresholds do not transfer and must be recalibrated, as planned.

**Password guessing looks stateful.** `hammer` ranks with `explorer`. The
model only learned from LLM agents, which rarely fail without end. Possible
answers are to require some successful actions before scoring, or to refit the
model with lab sessions. Both change the published method, so the choice belongs
in the calibration step, with its effect measured.

**Finer targets help.** With the paper's targets, where every `observe` and every
`enumerate` is the same action, `looper` ends above `explorer` (0.707 against
0.674), which is the wrong order. With the targets of decision 8 it ends below
(0.872 against 0.992).
