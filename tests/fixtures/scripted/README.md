# Scripted attacks, recorded 2026-12-22

One run of `lab/lab.sh attack all` on a freshly created lab.

- `archives.json.gz`: every event archived by the Wazuh manager, unedited
- `steps.jsonl`: the attacker's log of its 38 steps, used as ground truth

To record it again: `lab/lab.sh down`, `up`, `attack all`, `export data/raw`.
