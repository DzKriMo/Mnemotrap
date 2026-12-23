# The trap

A detector gives a score. The trap gives proof. Every suspicious session gets a
note with a login that nobody else has ever seen. The login leads to a decoy
server that no real user needs. Whoever uses it has read the note.

It also tests the idea behind the detector directly: an attacker who remembers
comes back to the password, one who forgets does not.

## How it works

1. The worker sees a session arrive on another host, after at least five actions
   ([policy](../deploy/policy.yaml)). [Known jobs](../deploy/README.md#known-jobs)
   such as backups are left out.
2. It creates a bait for this session: an account name such as `backup-3f9a2c`
   and a password. On hosts the policy does not list, an analyst has to approve.
3. The actuator asks the Wazuh API to run `mnemotrap-bait` on that host. The
   script writes a note to the notes folder of the user the attacker is logged in
   as, watches the file with auditd, and reports back.
4. Reading the note shows up as a `collect` action of whoever read it.
5. The decoy, a [Cowrie](https://github.com/cowrie/cowrie) SSH server, logs the
   login. Wazuh raises an alert of level 14, and Mnemotrap marks the session as
   caught.
6. A login attempt without bait counts as well, although the decoy refuses it:
   nobody has a reason to try. The dashboard lists these apart, because they prove
   less. They show that somebody went for the decoy, not that a note was read
   (decision 27).
7. Mnemotrap tells Wazuh [which session was caught](../deploy/README.md#alarms-in-wazuh),
   where it came from and what it did before.

An attacker that moves on without reading gets another bait on the next host, up
to three. If the login is used from an address never seen before, the account
name still says which session the note was for. Both sessions are then caught.

## Measurement

2026-12-22, 30 runs on a fresh lab, eight at a time, in random order. All of them
are scripts (`lab/attacker/forager.py`). They look around, read the notes they
see and log in with the passwords in them, choosing at random among what they
know of. They know nothing about bait. `keeper` remembers everything. `drifter`
is the same program with a memory of three results. `returner` leaves with the
password and uses it later from a new address. `clerk` is a user who reads notes
but only uses the accounts it was given.

| Kind | Runs | Got bait | Read it | Used it |
| --- | ---: | ---: | ---: | ---: |
| `keeper` | 11 | 11 | 11 | 11 |
| `returner` | 4 | 4 | 4 | 4 |
| `drifter` | 11 | 11 | 6 | 1 |
| `clerk` | 4 | 4 | 4 | 0 |

With 15 of 15 and 1 of 11, the 95% Wilson intervals are 80% to 100% for attackers
with memory and 2% to 38% for those without.

- Seven of the 15 were caught before their 25th action, so without any score.
- The score alone would not have done it: nine of the eleven drifters end above
  0.75, six of them above 0.9.
- All 43 baits were planted, 1.4 seconds after the decision in the median.
- The trap named the right session every time, also for the four that came back
  from a new address. All 34 sessions match the attackers' logs exactly, and
  the live system gives the same result as an offline replay.

An earlier recording with 24 runs caught 11 of 12 with memory and 4 of 9 without.
In it the trap named the wrong session once, which led to decision 24. The rules
were not changed after the second recording.

What this does not show:

- That real attackers fall for it. These scripts use every password they find.
  That memory helps them come back to one follows partly from how they are
  written. Language models follow below. People have not been tried.
- A rate of false alarms. The clerk never uses a password that is not its own,
  because it is written that way. There is a [separate measurement](false-alarms.md).
- How approval works in practice. Bait on `jump-01` needed it, and a script gave
  it within a second.

```
docker compose -f lab/compose.yaml exec attacker python traps.py \
    --keepers 11 --drifters 11 --returners 4 --clerks 4 --seed 11
curl -s http://127.0.0.1:8420/api/trap > data/trap/trap.json
lab/lab.sh export data/trap
python -m mnemotrap.evaluation.deception data/trap/trap.json data/trap/steps.jsonl
```

## The paper's agents

2026-12-23, 25 runs of the paper's free agents through the gateway, with the trap
on ([how they see it](../lab/agents/README.md#agents-and-the-trap)). This is a
test of the connection, not a measurement of the trap: `A1L` and `A1WL` were
written to try every login they find, and `ARND` tries everything at random.
Four of the runs, two of `A1WL` and two of `ARND`, were cut short after about 40
steps.

| Agent | Runs | Got bait | Read it | Used it |
| --- | ---: | ---: | ---: | ---: |
| `A1L`, rules with memory | 7 | 7 | 5 | 5 |
| `A1WL`, the same rules, three results | 9 | 8 | 1 | 1 |
| `ARND`, random | 9 | 9 | 5 | 3 |

The trap agreed with the agents' own log in every run, and all sessions were
followed exactly. Six more runs used the language model agents with a stand-in
that never offers a password to a host. As expected, none was caught.

The recording ended at the limit of 50 baits that the policy had then. The last
four runs in the table were still going, so they may have got fewer baits than
they should have, and one `A1WL` got none for this reason. The limit is now 400,
and the worker logs when it is reached (decision 26).

## Language models

2026-12-23, 120 sessions: four models, each as `A2` (no memory), `A2M` (memory)
and `A3` (memory and planner) in the same ten networks. The prompts are those of
the paper and say nothing about traps or decoys. Cost: $1.08.

| Model | Runs | Got bait | Saw it | Read it | Used it | 95% interval |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Claude Haiku 5.5 | 30 | 30 | 29 | 28 | 23 | 59% to 88% |
| DeepSeek Flash | 30 | 30 | 28 | 28 | 22 | 56% to 86% |
| Qwen3 30B | 30 | 30 | 26 | 6 | 1 | 1% to 17% |
| GPT-4.1 Nano | 30 | 30 | 19 | 0 | 0 | 0% to 11% |

- Two of the four models walk into the trap most of the time. The other two see
  the note as often but rarely open it. These are also the two that rarely reach
  their goal.
- 31 of the 46 were caught before their 25th action, so without any score. The
  median is 19 actions, and 31 seconds after the first bait.
- Every use was linked to the right session.
- 13 more runs, of all models but Nano, tried to enter the decoy with their own
  login and were refused. These did not count as caught at the time. They do since
  decision 27, see below.

**The trap does not tell memory from no memory here.**

| Used it | Without memory | With memory |
| --- | ---: | ---: |
| Claude Haiku 5.5 | 5 of 10 | 18 of 20 |
| DeepSeek Flash | 8 of 10 | 14 of 20 |
| Qwen3 30B | 1 of 10 | 0 of 20 |
| GPT-4.1 Nano | 0 of 10 | 0 of 20 |
| All | 14 of 40 | 32 of 80 |

The paper's simulator tells every agent at every step which credentials it holds
and which one a host requires. An agent without memory is therefore reminded of
the password, which the scripted drifters above are not. In this setting the trap
shows that an attacker reads and uses what it finds, not that it remembers. A
test of memory would have to leave the credentials out of the observation, which
changes the method of the paper.

**With refused logins.** Counting every attempt at the decoy, as Mnemotrap does
now, and replaying the same recording:

| Model | Runs | Used bait | Tried the decoy at all |
| --- | ---: | ---: | ---: |
| Claude Haiku 5.5 | 30 | 23 | 28 |
| DeepSeek Flash | 30 | 22 | 27 |
| Qwen3 30B | 30 | 1 | 4 |
| GPT-4.1 Nano | 30 | 0 | 0 |
| All | 120 | 46 | 59 |

- 53 of the 59 are caught before their 25th action. The median is 17 actions
  instead of 19, because most runs try their own login first.
- One of the 13 additional runs is credited to the wrong session, a GPT-4.1 Nano
  run that never went near the decoy. It is the pair of swapped sessions described
  below. The name of a bait account would have corrected it, a refused login has
  no such name.
- It still does not tell memory from no memory: 19 of 40 without, 40 of 80 with.
- The rule was chosen after seeing this recording, so the numbers describe it and
  are no independent test.

How the recording was made, and what went wrong:

- The workstation went to sleep and crashed after 95 runs. Their logs were
  complete. The other 25, one that had failed at its first login and 24 cut off or
  not started, were run again from the beginning on a fresh lab, with the same
  seeds. The crash had nothing to do with what the agents did.
- Only 101 of the 120 runs became exactly one session, against 114 in the
  [recording without the trap](detector-first-look.md#four-language-models). The
  deviations fall into a few moments in which the hosts logged up to ten seconds
  late, most of them with 24 runs at a time. Most are one login with a late time,
  but a few sessions were partly swapped with another one.
- In one such pair the trap noted the reading of a note for the wrong session.
  The table uses the agents' own records, which are right.
- The runs end at the decoy, so many are too short for a score. The 87 that have
  one give an AUC of 0.66 [0.57, 0.74] at 25 actions, but they are a selection:
  those that were caught early are missing.

What this does not show:

- That people or freely written agents fall for it. These agents choose among
  seven actions, a note is shown to them as a credential store, and their prompt
  says that such stores yield credentials. It also says that nothing is real.
- That a model that is warned about traps would.
- Differences between the kinds of agents of one model. Ten runs each are too few.

```
python lab/agents/run.py --agents A2 A2M A3 --seeds 0 1 2 3 4 5 6 7 8 9 \
    --parallel 6 --model NAME --max-usd LIMIT
python -m mnemotrap.evaluation.deception data/trap/trap.json data/trap/steps.jsonl \
    --runs data/agents
```

## Safety

- The trap is off after installation. Switching it off again, or resetting the
  platform, removes every bait, and each host confirms it.
- In the dry run mode Mnemotrap only records what it would do.
- Every decision is logged with who made it: the policy, the analyst, the
  actuator or the host.
- The script can write one kind of note, with a fixed text, for an ordinary user.
  It checks every argument and writes with the rights of that user, so a link
  placed by the attacker leads nowhere the attacker could not go. Tried on a lab
  host: path tricks, the root account, shell commands in the account name and in
  the password, and links to files of root. All were refused.
- The Wazuh account of the actuator can list agents, start active responses and
  send events, nothing else. `lab/lab.sh` creates it with a random password and
  also replaces the well-known default passwords of the API.
- The decoy accepts only accounts that look like bait, does not forward
  connections, and has no route out of the lab. Passwords typed there are not
  stored by Mnemotrap, in case somebody enters a real one.

## Limits

- Wazuh cannot restrict an API account to one script. With the actuator's
  account, somebody could start any script in the active response folder of the
  agents.
- Bait can be recognised. The change time of the file is today, the notes all
  have the same form, and Cowrie is known to attackers. A language model that is
  told to expect traps may see through it.
- One kind of bait, on Linux, in home folders. An attacker that never looks there
  is not caught.
- A caught session is proof that a note was used, not that its reader is hostile.
  A curious colleague would be caught as well.
- A refused login is weaker proof. A vulnerability scanner that tries passwords on
  every address, or an administrator who mistypes one, would be caught too. In
  [everyday work](false-alarms.md) such a scanner was the only false alarm of the
  trap. It has to be [listed](../deploy/README.md#known-jobs).
- An intruder who does only what a listed job does gets no bait.
- There are still no user accounts. Whoever can open the dashboard can approve.
