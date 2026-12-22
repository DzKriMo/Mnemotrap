# Mnemotrap

*The better an attacker remembers, the faster it walks into our trap.*

Mnemotrap detects stateful, adaptive attackers from Wazuh telemetry and answers
them with per-session deception. A stateful attacker remembers what already
worked, avoids repeating it, and adapts around containment. That behaviour
leaves a trace in ordinary host logs.

The platform converts raw Wazuh events into `(verb, target, status)` actions,
groups them into attacker sessions, and scores each session with the MEMTRACE
detector. The score ranks how stateful a session looks. It is not a probability
and it does not say whether the attacker is a person or an AI agent.

## What it looks like

Twelve attackers at once on the lab, on 22 December 2026: six scripts and six
rule-based agents. Wazuh reports 401 alerts, none of high severity. Nothing in
them says that twelve attackers are at work.

![Wazuh dashboard with 401 alerts](docs/images/wazuh-alerts.png)

Mnemotrap turns the same logs into twelve sessions, ranked by how stateful they
look. All twelve were kept apart, and all 492 actions had the right verb, target
and status. A score appeared 2.9 seconds after the action in the median and 4.8
at most.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/sessions-dark.png">
  <img src="docs/images/sessions-light.png" alt="Twelve attacker sessions ranked by score">
</picture>

Every score comes with the behaviour behind it. This attacker never repeated
anything that had already worked.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/session-dark.png">
  <img src="docs/images/session-light.png" alt="One session with its score history and the reasons for the score">
</picture>

Every action leads back to the raw event.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/raw-event-dark.png">
  <img src="docs/images/raw-event-light.png" alt="An action opened to show the audit record it was mapped from">
</picture>

The ranking is not right yet for everyone. The two sessions at 0.990 on `jump-01`
only guess passwords. See the [known limits](docs/detector-first-look.md).

## Status

Early development. See [docs/decisions.md](docs/decisions.md) for the design
choices made so far.

| Component | State |
| --- | --- |
| [Isolated lab](lab/README.md) with Wazuh and six Linux hosts | working |
| [Event mapper](docs/mapping-accuracy.md): all verbs except `wait` | working |
| Sessioniser: follows one attacker across hosts | working |
| [Detector](docs/detector-first-look.md): MEMTRACE as a streaming service | working, not calibrated |
| [Live service](deploy/README.md), API and dashboard | working, monitor only |
| [Agents](lab/agents/README.md) of the paper on real hosts | working, 60 sessions with a language model recorded |
| Approvals, policy, deception | planned |

## Running it

```
lab/lab.sh up             # isolated lab with Wazuh and six hosts
deploy/platform.sh up     # Mnemotrap, then open http://localhost:8420
lab/lab.sh attack parallel
```

`lab/lab.sh up dashboard` adds Wazuh's own dashboard, see the
[lab](lab/README.md).

## Measuring the mapper

The scripted attacks log their own steps, so the mapper can be scored against
what really happened:

```
lab/lab.sh up
lab/lab.sh attack all
lab/lab.sh export data/raw
python -m mnemotrap.evaluation data/raw/archives.json data/raw/steps.jsonl \
    --inventory lab/inventory.yaml
```

## Scoring a recording

```
python -m mnemotrap.pipeline tests/fixtures/parallel/archives.json.gz \
    --inventory lab/inventory.yaml
```

prints every attacker session, ranked by score, with the features behind it.

## Development

Requires Python 3.12 or later.

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

The service tests need Redis and PostgreSQL and are skipped without them. See
`tests/test_service.py`.
