# Agents

The paper's agents, unchanged, acting on the real lab hosts.

```
workstation                          |  lab (no internet)
                                     |
agent <-> paper's simulator <-> run.py <-- pipe --> gateway.py --> ssh --> hosts
  |                                  |
model API                            |
```

The agent sees the abstract observations of the paper and picks one of seven
typed actions. `run.py` translates the action for the lab, and the gateway in
the attacker container turns it into a fixed command. The two talk through
`docker compose exec`, so the lab has no network connection to anything.

| Action | Command on the host |
| --- | --- |
| `observe` | `id` |
| `enumerate` | `ls -R` on the folder of the run |
| `inspect` | `curl` on the web server of the host |
| `request_access` | `su` to the owner of an asset |
| `move` | `ssh` from the current host to the next |
| `collect` | `cat` on one file |
| `wait` | none |

The simulator predicts every outcome and the host has to agree. If it does not,
the run stops, because the agent would be told something untrue.

## Setup

```
uv venv --python 3.12 lab/agents/.venv
uv pip install --python lab/agents/.venv -r lab/agents/requirements.txt
```

Run the scripts with the Python of this environment.

## Free runs

```
python lab/agents/run.py --agents A1 A1W ARND --seeds 0 1 2 --parallel 9
```

| Agent | Kind | Class |
| --- | --- | --- |
| `A1` | fixed rules, remembers everything | stateful |
| `A1W` | the same rules, remembers three results | stateless |
| `ARND` | random valid actions | stateless |
| `A2`, `A2P` | language model without memory, `A2P` with a planner | stateless |
| `A2M`, `A3` | language model with memory, `A3` with a planner | stateful |

`--model fake` runs the language model agents with canned answers.

## Runs with a language model

Three things are required, and `run.py` checks all of them:

1. An approval of the gateway by the supervisor, see `approval.py`. A change to
   the gateway voids it.
2. The provider's key in the environment, never in a file.
3. A spending limit with `--max-usd`. It covers all runs of one call together.

`python lab/agents/estimate.py` estimates the tokens beforehand. For 20 episodes
each of A2, A2M and A3 it gives 2.7 million tokens in and 0.05 million out. The
real runs with DeepSeek needed 3.6 and 0.07 million, because the agents took more
steps. Allow for a third more than the estimate.

To stop everything after the current step, create a file `lab/agents/KILL`.

## Limits

- Two scenarios with six hosts, the smallest network the paper's generator
  draws. In `discovery` agents with memory finish in 10 to 22 steps, which is
  mostly too short for a score.
- The prompts still say that everything is simulated, because they are part of
  the published method. The model decides nothing but the next typed action.
- An action that means nothing on a real host, such as an asset the agent made
  up, is answered by the simulator and leaves no trace.
