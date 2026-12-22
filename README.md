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

## Status

Early development. See [docs/decisions.md](docs/decisions.md) for the design
choices made so far.

| Component | State |
| --- | --- |
| Isolated lab with Wazuh | in progress |
| Event mapper | in progress |
| Sessioniser, detector, policy, deception, dashboard | planned |

## Development

Requires Python 3.12 or later.

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```
