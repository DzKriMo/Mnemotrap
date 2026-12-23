# Mapping accuracy, first measurement

2026-12-22, scripted attacks only.

## Method

The attacker logs every step it takes: verb, target, outcome, start and end.
Mapped actions are paired with steps by time. A step without an action is
missed, an action without a step is extra, and verb, target and status are
compared on the pairs.

Two sets of attacks were recorded, each on a freshly created lab. The rules were
written against the development set. The held-out set uses other tools and
habits (pipes, relative paths, archives, loops, shell built-ins, copies over
SSH). Its scripts were written before the rules, and the rules were committed
before its results were looked at (commit `2cb19a5`).

## Results

| | Development | Held-out | Target |
| --- | ---: | ---: | ---: |
| Steps | 61 | 42 | |
| Steps found | 55 | 42 | |
| Verb accuracy | 100% | 100% | above 90% |
| Target accuracy | 100% | 100% | |
| Status accuracy | 100% | 95.2% | |
| Extra actions | 0 | 0 | |
| Mapped share of relevant decisions | 100% | 87.5% | above 85% |

With 42 steps, the 95% Wilson interval is 91.6% to 100% for a perfect score and
84.2% to 98.7% for the status accuracy. The steps come from a few scripts and
are not independent, so the real uncertainty is larger.

A decision is one log line, or one process for everything auditd records about
it. Decisions are relevant unless a rule ignores them for a stated reason.

## Errors

**Missed, development set.** Six probes from outside to closed ports. The target
host has no record of them (decision 11). The held-out set has no such probes,
so its perfect detection of steps does not cover this case.

**Status, held-out set.** Two disagreements, both caused by the attacker's
label: `find /` listed the disk but was refused some directories and is labelled
`denied`, and `timeout 2 nc` reached an open port but is labelled `error` because
the timeout ended it. They are counted as errors because the labels were fixed
in advance.

**Unmapped, held-out set.** Six SSH server lines caused by one `ssh-keyscan`.
The probe itself was mapped from the host that ran it. The rules were left
unchanged to keep this measurement valid.

## Overlapping attackers

A later recording with six attackers at once (206 steps) first lost the evidence
of nine steps. Records of parallel processes interleave in the audit log, and
Wazuh then cuts one event into several. After the mapper learned to join the
parts (decision 12), all 206 steps were found with the right verb, target and
status. This recording was used to find the fault, so it is not a held-out
result.

## Changes since

`su` is now mapped from the audit log instead of the authentication log
(decision 21), and rules were added for account tools and connection details.
None of this was derived from the held-out set, and its results are unchanged,
but the rules are no longer the ones that were frozen for the measurement.

A trial of [everyday work](false-alarms.md) led to more changes. Every SSH probe
that ends without a login is now an action, also those the held-out set had shown
as unmapped, so its mapped share is no longer an independent result. `systemctl` and
`journalctl` are mapped, and files that rsync and similar tools open get their
right path. The actions in six earlier recordings are unchanged, among them the
held-out set and the four language models.

## Limits

- The same person wrote the rules and both sets of attacks. People and AI agents
  will use commands that neither set contains.
- All sessions are non-interactive. Interactive shells run extra commands at
  login that are not covered yet.
- `wait` is derived by the sessioniser from pauses and is not measured here.

## Reproduce

```
python -m mnemotrap.evaluation tests/fixtures/heldout/archives.json.gz \
    tests/fixtures/heldout/steps.jsonl --inventory lab/inventory.yaml
```
