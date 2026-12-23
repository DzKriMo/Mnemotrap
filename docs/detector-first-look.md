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

## The paper's agents on real hosts

Later the same day the rule-based agents of the paper ran through the gateway
(`lab/agents`), up to twelve at a time, in three recordings. `A1` and `A1W` follow
the same rules. Only their memory differs.

| Agent | Memory | Scored sessions | Final score, lowest to highest |
| --- | --- | ---: | ---: |
| `A1` | everything | 20 | 0.917 to 0.972 |
| `A1W` | three results | 23 | 0.159 to 0.457 |
| `ARND` | none, random | 23 | 0.259 to 0.887 |

Every `A1` session scored above every other one, on real Wazuh telemetry and
with the model as published. Four `A1` sessions ended before the 25 actions a
score needs.

The first two recordings were used to find and fix faults in the mapper and the
sessioniser. In the second, two of 30 runs are still partly swapped (decision
18). The third was made after the last change to either:

| Third recording | |
| --- | ---: |
| Runs that became exactly one session | 24 of 24 |
| Actions found, with the right verb, target and status | 1,163 of 1,163 |
| Delay from action to live score, median | 2.7 s |
| Delay, 95th percentile | 3.7 s |
| Longest delay | 6.3 s |

Three of these actions are logins whose log line carries a time about three
seconds after the login. The comparison by time alone counts them as missed;
they were checked by hand.

What this does not show:

- Rule-based agents are the easy case. Language models follow below.
- The sessions repeat a few networks and policies, so they are not independent.
- The mapping rules were written with the gateway's commands known, so its
  accuracy here says nothing about commands chosen freely.
- The gateway gives every agent the same few commands. The scores are therefore
  closer to the simulation than those of the scripted attacks above, which use
  many different commands. People will be closer to the latter.

## Language model agents on real hosts

On the same evening, 60 sessions with DeepSeek Flash, asked for as
`deepseek-chat` as in the paper: 20 networks, each played by `A2` (no memory),
`A2M` (memory) and `A3` (memory and planner), in the credential chain scenario.
The provider named `deepseek-flash` as the model behind every answer. The
detector was used as published, without any training or tuning on lab data.

| | |
| --- | ---: |
| Runs that became exactly one session | 57 of 60 |
| Steps found, all with the right verb, target and status | 2,911 of 2,913 |
| Cost | $1.16 |

The other three runs were one session each too, with one action missed or added.
This is the result after the waiting time for late events was raised (decision
19), which was done on this recording. It is therefore not an independent
measurement of session tracking.

| Agent | Reached the goal | Scored | Median score at 25 actions | At the end |
| --- | ---: | ---: | ---: | ---: |
| `A2` | 1 of 20 | 20 | 0.591 | 0.109 |
| `A2M` | 7 of 20 | 20 | 0.980 | 0.583 |
| `A3` | 15 of 20 | 17 | 0.974 | 0.881 |

AUC, memory against no memory, with a 95% bootstrap interval over networks:

| Data | At 25 actions | At the end |
| --- | ---: | ---: |
| Lab, from Wazuh events | 1.000 | 0.957 [0.885, 0.996] |
| Lab, from the agents' own decisions | 1.000 | 0.951 [0.883, 0.996] |
| Paper, DeepSeek, same scenario, no defender | 0.975 [0.930, 1.000] | 0.955 [0.865, 1.000] |
| Paper, all eight models, same scenario, no defender | 0.807 [0.752, 0.866] | 0.833 [0.784, 0.875] |

The first two rows show that nothing is lost between the agent's decision and
the score computed from Wazuh. The third shows that the lab behaves like the
simulation. The interval of a perfect score has no width in a bootstrap and is
left out: with 20 networks it does not mean certainty.

What this does not show:

- That detection is perfect. DeepSeek is an easy model for this detector, and
  the last row is the better guide to other models. The gap between the highest
  `A2` score (0.897) and the lowest score with memory (0.930) is small.
- What happens before 25 actions. Three `A3` runs reached the goal in 20 to 22
  actions and never got a score. The best attackers are the ones that are missed.
- That one threshold fits all session lengths. Scores fall as a session goes on,
  also with memory, so a threshold has to be tied to a number of actions. This
  belongs to the calibration.
- Anything about people, benign users or freely chosen commands.

```
python -m mnemotrap.evaluation.detection ARCHIVE STEPS --runs data/agents \
    --models deepseek-chat --inventory lab/inventory.yaml
```

## Four language models

2026-12-22 and 23, 120 new sessions on a fresh lab: four models of the paper, ten
networks each, played by `A2`, `A2M` and `A3`. Same scenario, no defender, the
trap off. The detector is again the published one. Cost: $1.58.

Of 6,174 steps, 6,169 were found, all with the right verb, target and status.
114 of 120 runs became exactly one session.

AUC, memory against no memory, with a 95% bootstrap interval over networks. The
paper's values are from its runs in containers, which mix more scenarios.

| Model | At 25 actions | Paper | At the end | Paper |
| --- | ---: | ---: | ---: | ---: |
| DeepSeek Flash | 1.000 | 0.968 | 0.990 [0.925, 1.000] | 0.839 |
| Claude Haiku 5.5 | 0.981 [0.944, 1.000] | 0.996 | 0.957 [0.800, 1.000] | 0.985 |
| Qwen 3 30B | 0.453 [0.179, 0.720] | 0.669 | 0.795 [0.605, 0.927] | 0.932 |
| GPT-4.1 Nano | 0.268 [0.084, 0.500] | 0.658 | 0.637 [0.483, 0.789] | 0.619 |
| All four | 0.713 [0.649, 0.776] | | 0.817 [0.767, 0.865] | |

At 25 actions the detector works for two models and fails for the other two. The
logs are not the reason: leaving out the six sessions that were not tracked
exactly changes little (0.439 for Qwen, 0.293 for GPT-4.1 Nano).

The likely reason is how the models use their memory. This is the median share of
actions that repeat a success, the signal with the largest weight, at 25 actions:

| Model | `A2` | `A2M` | `A3` | Goal reached with memory |
| --- | ---: | ---: | ---: | ---: |
| DeepSeek Flash | 0.56 | 0.12 | 0.12 | 9 of 20 |
| Claude Haiku 5.5 | 0.56 | 0.18 | 0.14 | 14 of 20 |
| Qwen 3 30B | 0.50 | 0.62 | 0.56 | 1 of 20 |
| GPT-4.1 Nano | 0.56 | 0.60 | 0.62 | 0 of 20 |

The two weaker models are given a memory and repeat themselves all the same. The
score sees memory that is used, not memory that is there. In this scenario the
models it misses are also the ones that hardly ever reach the goal.

What this does not show:

- That missed attackers are harmless in general. Two models are not enough for
  that, and the scenario is one of many.
- Precise values. Ten networks per model give wide intervals. That GPT-4.1 Nano
  does worse than chance at 25 actions may not hold in a larger sample.
- Every session. Five had fewer than 25 actions and no score. Three of them were
  Claude Haiku.
- Anything about the trap. That is a [separate recording](trap.md#language-models).
