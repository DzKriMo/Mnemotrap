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
knows its own scanner and can leave it out, see [below](#with-known-jobs-listed).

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
- Jobs that are known (backup, automation, monitoring, scanners) are now listed,
  see below. Administrators cannot be listed: their accounts are what attackers
  want.
- More than one kind of evidence is needed to rank administrators below attackers.
  That would change the detector, which is a decision for the supervisor.

## With known jobs listed

The five jobs are now in [known-jobs.yaml](../deploy/known-jobs.yaml)
([decision 29](decisions.md)). Replaying the recording above with this list, and
with the addresses the jobs had then, all 100 runs of jobs stay known. The runs
with a score of 0.9 or more among the suspects fall from 76 to the 16
administrators, and nobody is caught wrongly.

The list was written after looking at that recording, so it was tested on a new
one: 2026-12-23, 66 runs in 10 minutes on a fresh lab, with the list committed
(`fbabf1d`) before. Nine of them are an `intruder`, who has taken over the backup
machine, logs in to a server with the backup's own login and looks around.

| Activity | Runs | Known to the end | Suspects with 0.9 or more | Got bait | Caught |
| --- | ---: | ---: | ---: | ---: | ---: |
| Backup | 8 | 8 | 0 | 0 | 0 |
| Automation (Ansible) | 8 | 8 | 0 | 0 | 0 |
| Monitoring | 8 | 8 | 0 | 0 | 0 |
| Port scanner | 8 | 8 | 0 | 0 | 0 |
| Scanner for default logins | 9 | 9 | 0 | 0 | 0 |
| Administrator | 8 | 0 | 4 | 8 | 0 |
| Developer | 8 | 0 | 0 | 1 | 0 |
| `intruder` | 9 | 0 | 0 | 9 | 9 |

- No job left the list, and none got bait. The trap caught nobody wrongly.
- Every intruder left the list at the second or third action and used a bait login
  by the 24th, before there was a score. They all work as `archiver`, so later ones
  also found the notes of earlier ones and often used one of those.
- Four of the eight administrators had enough actions for a score, all above 0.95.
  They stay the open problem of the score.
- Before the platform was restarted, four of the 66 sessions had the same actions
  in another order than in the replay, because 3% of the log lines arrived more than
  two seconds late. After a restart both were identical. No verdict about a job
  differed.

What the list cannot see:

- An intruder who does only what the job does. Copying files with the backup's
  login from the backup's address looks like the backup. The job for automation may
  run almost any command that observes, so it hides more than the others.
- Programs the mapper has no verb for, such as `rm` or `python3`. They are counted,
  but they do not end a job.
- The intruder is a script that looks around at once and uses every login it finds.
  That all nine were caught says that the way around the list is closed for this
  behaviour, not how often real intruders would be caught.
- One run of a job is much like another, as before.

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

The second recording:

```
lab/lab.sh everyday --only intruder --runs 8 --parallel 1 --seed 21 &
lab/lab.sh everyday --runs 8 --parallel 5 --seed 21
python -m mnemotrap.evaluation.false_alarms data/known-jobs/archives.json \
    data/known-jobs/runs.jsonl --trap data/known-jobs/trap.json \
    --inventory lab/inventory.yaml --known-jobs deploy/known-jobs.yaml
```

One more run of `intruder` and of `login_scanner` came before, as a trial, and is
counted. Since then the activities have fixed ranges of addresses. The first
recording was made when they were mixed.

Bait on `jump-01` needs approval, which a script gave within a second.
