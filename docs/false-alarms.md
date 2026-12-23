# False alarms

2026-12-23, 140 runs of everyday work in 24 minutes, five at a time, with the trap
on. Nobody in these runs attacks anything. Ten scripted attackers (`keeper`) were
mixed in. The activities use real tools: ssh in a terminal, rsync, Ansible, nmap
([what each one does](../lab/README.md#everyday-work)).

The rules of the mapper were first extended on a separate trial with one run of
each activity, and committed (`1bc9021`, `a78e4a1`) before this recording was made.

## Result

A run raises an alarm by score if any of its scores reaches the limit. In the
recording with [four language models](detector-first-look.md#four-language-models)
a limit of 0.9 is reached by 36 of 80 agents with memory and by 1 of 40 without.

| Activity | Runs | Scored | Highest score, median | 0.9 or more | Read bait | Caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Administrator | 20 | 16 | 0.978 | 16 | 9 | 0 |
| Developer | 20 | 0 | | 0 | 0 | 0 |
| Backup | 20 | 20 | 0.992 | 20 | 18 | 0 |
| Automation (Ansible) | 20 | 20 | 0.995 | 20 | 0 | 0 |
| Monitoring | 20 | 20 | 0.998 | 20 | 0 | 0 |
| Port scanner | 20 | 20 | 0.116 | 0 | 0 | 0 |
| Scanner for default logins | 20 | 20 | 0.759 | 0 | 0 | 20 |
| All | 140 | 116 | | 76 | 27 | 20 |

**The score alone cannot raise alarms.** Every administrator with enough actions,
every backup, every Ansible run and every round of monitoring looks as stateful as
the best attackers. No limit helps: they score higher. The chance that an agent
with memory scores above everyday work is 0.32 at 25 actions, where 0.5 would be
guessing.

This is what the detector was built to do. Its main signal is that somebody does
not repeat what already worked, and orderly work does not either. The paper
separates agents with memory from agents without. It does not claim to separate
attackers from everybody else.

**The trap raises few false alarms, and all of one kind.** 27 runs read a note,
none used the login in it. The only ones caught are the scans for default logins,
which try passwords on every address, and so also on the decoy. A real network
knows its own scanner and can leave it out.

**Sessions hold.** All 140 runs became exactly one session, also Ansible, which
works on six hosts at once. With the attackers and three short tests before, the
live system found 153 sessions, the same ones, with the
same ids, as the replay of the recording.

## The attackers in between

Eight of the ten were caught. The other two show what a busy network does:

- One got its second bait six seconds after its last action. Mnemotrap normally
  sees an action after 2.8 seconds. In this recording 5% took more than 22 seconds,
  the slowest a minute. The hosts are the cause: in bursts, their Wazuh agents
  read the audit log late, while the SSH log still arrives within a second.
- One could not log in to the second host. The scanner for default logins had used
  up the connections its SSH server allows.

The target of five seconds from action to score is therefore not met under this
load, which packs many days of work into half an hour.

## What Mnemotrap does not understand

Of all decisions about relevant events, 60% became an action, against more than
85% in the recordings of attacks. Most of the rest are programs that change
something: `mkdir`, `chmod`, `rm`, `python3`, `useradd`. The paper has seven verbs, and none of
them means "changes something". These events are counted, not guessed.

## What this does not show

- The rate in a real company. The work was made up by the author of the rules, and
  the runs of one job are nearly identical, so 20 of them are not 20 independent
  observations.
- What a curious person does. No administrator here tries the login from the note,
  because none is written to. A real one might.
- That developers are safe from the score. Their runs were too short to get one.
- How it looks over days. Each run has its own address. In reality the same
  administrator comes back, and sessions grow longer.
- One of the 20 backups stopped early, because Ansible removed a file while it was
  being copied. It is counted all the same.

Two side effects: 217 of the 230 baits were set for everyday work, and the backups
copied the notes, so the logins in them also exist in the backup.

## What follows

- The alarm has to come from the trap. The score can sort sessions, and explain
  them, but should not wake anybody.
- Jobs that are known (backup, automation, monitoring, scanners) should be listed,
  so that they neither get bait nor appear among the suspects. Administrators
  cannot be listed: their accounts are what attackers want.
- More than one kind of evidence is needed to rank administrators below attackers.
  That would change the detector, which is a decision for the supervisor.

## Reproduce

```
curl -X PUT -H 'Content-Type: application/json' -d '{"mode":"on"}' \
    http://127.0.0.1:8420/api/trap/mode
lab/lab.sh everyday --runs 20 --parallel 5 --seed 11
curl -s http://127.0.0.1:8420/api/trap > data/everyday/trap.json
lab/lab.sh export "$PWD/data/everyday"
python -m mnemotrap.evaluation.false_alarms data/everyday/archives.json \
    data/everyday/runs.jsonl --trap data/everyday/trap.json --inventory lab/inventory.yaml
```

Bait on `jump-01` needs approval, which a script gave within a second.
