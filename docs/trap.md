# The trap

A detector gives a score. The trap gives proof. Every suspicious session gets a
note with a login that nobody else has ever seen. The login leads to a decoy
server that no real user needs. Whoever uses it has read the note.

It also tests the idea behind the detector directly: an attacker who remembers
comes back to the password, one who forgets does not.

## How it works

1. The worker sees a session arrive on another host, after at least five actions
   ([policy](../deploy/policy.yaml)).
2. It creates a bait for this session: an account name such as `backup-3f9a2c`
   and a password. On hosts the policy does not list, an analyst has to approve.
3. The actuator asks the Wazuh API to run `mnemotrap-bait` on that host. The
   script writes a note to the notes folder of the user the attacker is logged in
   as, watches the file with auditd, and reports back.
4. Reading the note shows up as a `collect` action of whoever read it.
5. The decoy, a [Cowrie](https://github.com/cowrie/cowrie) SSH server, logs the
   login. Wazuh raises an alert of level 14, and Mnemotrap marks the session as
   caught.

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
  written. Language models and people have not been tried.
- A rate of false alarms. The clerk never uses a password that is not its own,
  because it is written that way.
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

Language models have not met the trap yet. An estimate from the 120 recorded
sessions of [four models](detector-first-look.md#four-language-models): applying
the policy to them, all would have got bait, and 82 would have listed the files
again after it was planted, so that they would have seen it. Whether they would
have used it is what a run has to show.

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
- The Wazuh account of the actuator can list agents and start active responses,
  nothing else. `lab/lab.sh` creates it with a random password and also replaces
  the well-known default passwords of the API.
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
- There are still no user accounts. Whoever can open the dashboard can approve.
