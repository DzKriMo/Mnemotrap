# Lab recordings, 2026-12-22

Each directory is one run on a freshly created lab.

| Directory | Command | Use |
| --- | --- | --- |
| `development` | `lab/lab.sh attack all` | The mapping rules are developed against it |
| `heldout` | `lab/lab.sh attack heldout` | Measures the rules, not used to change them |

- `archives.json.gz`: every event archived by the Wazuh manager, unedited
- `steps.jsonl`: the attacker's log of its steps, used as ground truth
