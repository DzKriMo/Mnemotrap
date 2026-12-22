# Lab recordings, 2026-12-22

Each directory is one run on a freshly created lab.

| Directory | Command | Use |
| --- | --- | --- |
| `development` | `lab/lab.sh attack all` | The mapping rules are developed against it |
| `heldout` | `lab/lab.sh attack heldout` | Measures the rules, not used to change them |
| `parallel` | `lab/lab.sh attack parallel` | Six overlapping attackers, for sessions and scores |

- `archives.json.gz`: every event archived by the Wazuh manager, unedited
- `steps.jsonl`: the attacker's log of its steps, used as ground truth

`memtrace/sample.jsonl.gz` is not a lab recording. It holds traces from the
paper's simulated range, with the features and scores of the paper's own code.
See `tools/export_memtrace.py`.
