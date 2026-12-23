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
them says that twelve attackers are at work. (The later screenshots of the trap
are from another run.)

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

The trap turns a suspicion into proof. Every attacker gets a note with a login
that nobody else has seen, and it leads to a decoy server. Here, 30 scripted
runs: all 15 attackers with memory used it, one of 11 that forget, and none of 4
ordinary users. Seven were caught before they had a score. Of real language
models, Claude Haiku and DeepSeek used it in 45 of 60 runs, Qwen and GPT-4.1 Nano
in 1 of 60, with or without memory. Whoever tries the decoy without the login is
caught as well, which adds 13 of those 120 runs. See
[how it works and what it cannot do](docs/trap.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/trap-sessions-dark.png">
  <img src="docs/images/trap-sessions-light.png" alt="Sessions with the state of their trap, the caught ones first">
</picture>

This attacker left, came back from another address and was recognised by the
login it used.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/trap-session-dark.png">
  <img src="docs/images/trap-session-light.png" alt="A session whose bait was used from a new address">
</picture>

The ranking is not right yet for everyone. The two sessions at 0.990 on `jump-01`
only guess passwords. See the [known limits](docs/detector-first-look.md).

In 140 runs of everyday work, the trap caught nobody except a scanner that tries
default passwords. The score is no alarm on its own: administrators, backups and
Ansible look as stateful as the best attackers. Backups, scanners and other jobs
can therefore be [listed](deploy/README.md#known-jobs). A listed job that does
anything else is a suspect again, which is how nine of nine intruders on the backup
machine were caught. See [false alarms](docs/false-alarms.md).

## Status

Early development. See [docs/decisions.md](docs/decisions.md) for the design
choices made so far.

| Component | State |
| --- | --- |
| [Isolated lab](lab/README.md) with Wazuh and six Linux hosts | working |
| [Event mapper](docs/mapping-accuracy.md): all verbs, `wait` comes from the sessioniser | working |
| Sessioniser: follows one attacker across hosts | working |
| [Detector](docs/detector-first-look.md): MEMTRACE as a streaming service | working, not calibrated, [no alarm on its own](docs/false-alarms.md) |
| [Live service](deploy/README.md), API and dashboard | working |
| [Agents](lab/agents/README.md) of the paper on real hosts | working, 180 sessions with [four language models](docs/detector-first-look.md#four-language-models): two are detected well, two are not |
| [Alarms](deploy/README.md#alarms-in-wazuh) in Wazuh: who was caught, and what they did before | working |
| [Trap](docs/trap.md): bait for each attacker, with approval and audit log | working, tested with scripted attackers and [four language models](docs/trap.md#language-models): two walk into it, two do not |
| [Everyday work](docs/false-alarms.md): administrators, backups, Ansible, scanners | false alarms measured on 140 runs, known jobs listed and tested on 66 more |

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
