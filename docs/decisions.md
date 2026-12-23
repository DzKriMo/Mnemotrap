# Decisions log

Each entry records a choice that would be expensive to reverse, and why it was
made. New entries go at the end. A reversed decision is marked, not deleted.

## 1. Lab hosts are virtual machines, not containers

2026-12-22

The mapper needs auditd records (`execve`, `connect`, file watches) from every
lab host. The Linux audit subsystem is not namespaced: the kernel refuses audit
configuration from any process outside the initial PID namespace, and there is a
single audit stream per kernel. Under Docker Desktop on WSL2 no container runs
in the initial PID namespace, so auditd fails with `EPERM` even with every
audit capability granted. On a native Linux host it would start, but events from
all lab hosts and from the workstation itself would be mixed in one log.

Each lab host is therefore a small Debian guest under QEMU/KVM, wrapped in a
container so that Docker Compose still starts and stops the whole lab. Every
guest has its own kernel, its own auditd and its own Wazuh agent, configured as
they would be on a real server.

Cost: about 512 MB of memory per host, and the workstation must expose
`/dev/kvm`.

## 2. One Python package under `src/`

2026-12-22

The services share the action schema and the lab inventory. They live in a
single `mnemotrap` package (`mnemotrap.mapper`, `mnemotrap.sessioniser` and so
on) instead of separate top-level packages, which avoids generic import names
and duplicated packaging. The lab, connector configuration and documentation
stay at the top level.

## 3. One raw line per login attempt becomes an action

2026-12-22

A single failed SSH login writes up to six events: two or three lines in the
SSH server log, and `USER_AUTH` and `USER_LOGIN` records in the audit log.
Mapping more than one of them would count the attempt several times and inflate
every repetition feature.

The server's own verdict line (`Accepted` or `Failed`) is the only one mapped.
The others are ignored by explicit rules that state the reason, so they are
counted separately from events nobody has looked at.

A successful login from a monitored host is a `move`. From anywhere else it is
a `request_access` with status `ok`. It is never both.

Known limit: attempts that offer only keys write no verdict line at the default
log level and are not seen.

## 4. Actions carry the time written by the host

2026-12-22

Wazuh stamps events when the manager receives them, a second or more after they
happened and not always in order. Actions use the time in the log line itself.
This only works if host clocks agree, so lab guests follow the clock of the
machine that runs them. Before that change they were up to 0.75 seconds apart,
enough to swap actions seen on different hosts. A real deployment needs NTP.

## 5. Agents resume where they stopped

2026-12-22

The first recording lost two of nine login attempts. The Wazuh agent restarts
itself when it receives its first shared configuration, about 25 seconds after
enrolment, and by default it then skips everything logged while it was down.

Lab agents set `only-future-events` to `no`, which resumes from the last
position, and `auto_restart` to `no`. The first setting matters outside the lab
too: with the default, any agent restart silently removes actions from a
session.

## 6. Raw events are identified by content

2026-12-22

Wazuh event ids are not unique. Events read in the same batch share one. The
mapper identifies a raw event by a hash of the host name and the full line.

## 7. Commands are decided when their process ends

2026-12-22

The audit record of a command only says that it started. `ls /root` as an
ordinary user, `cat` on a missing file and `nc` to a closed port all start
successfully. The outcome is in later records: a denied open, a connection, the
exit code.

The sensor therefore also records process exits and denied opens, and the mapper
follows each process from start to exit before it decides. An action keeps the
time at which it happened, but is published when its process ends, or after ten
seconds for processes that keep running.

What a process did has priority over its name. Any program that reads a file
below a sensitive path gives a `collect`, and any outbound connection gives an
`inspect`, including shell redirections and interpreters.

Known limits: a process still running after ten seconds has no exit code yet
and is assumed to have succeeded, and shell built-ins that touch neither a
sensitive file nor the network leave no trace.

## 8. Targets name the information asked for

2026-12-22

In the simulated range of the paper, `observe` and `enumerate` have no target,
so any second use is a repetition. On a real host that would make `whoami`
followed by `uname` a repeated action, and every careful operator would look
forgetful.

Targets on real hosts name the question: `host://web-01/identity` for `whoami`
and `id`, `host://web-01/system` for `uname` and `/etc/os-release`,
`host://web-01/accounts` for `getent passwd` and `/etc/passwd`. Listing files
targets the directory. Asking the same question in another way is still a
repetition.

This departs from the paper, so the detector's thresholds cannot be carried
over without recalibration, which the specification already plans.

## 9. Audit events are put back in order

2026-12-22

Wazuh analyses events in several threads and archives them slightly out of
order. In the first recording 29 of 577 audit events arrived late, by up to
0.45 seconds, so that a file was sometimes read before its process had started.
The mapper holds audit events for one second and sorts them by time and serial
number. This adds one second to the detection delay, against a target of five.

## 10. The audit verdict decides for sudo

2026-12-22

`sudo -n` writes nothing to the authentication log when the user is not in the
sudoers file. Automated attackers use exactly that form because it never waits
for a password. The audit log has a `USER_CMD` record with a verdict for every
call, so sudo is mapped from there and its log lines are ignored as repetitions.

## 11. Probes from outside to closed ports are not visible

2026-12-22

A refused connection leaves no trace on the target host: no process handles it
and auditd does not see it. Only probes that reach an open port, or that start
on a monitored host, are mapped. Seeing the rest needs a network sensor, which
is outside version 1. The mapping report counts these steps as missed.

## 12. Audit events are joined from their parts

2026-12-22

When processes run at the same time, the kernel interleaves their audit records
and the Wazuh agent, which groups neighbouring lines, cuts single events into
several. The command line, the path or the peer address then arrives as a
separate event. With six parallel attackers this hid the evidence of nine steps
out of 206. The buffer of decision 9 now also joins events with the same host
and serial number.

## 13. Sessions follow logins, not only addresses

2026-12-22

A session starts with the address an attacker comes from. When a login
succeeds, the audit session number identifies everything that runs in it, on
every account the attacker switches to with sudo. An SSH connection that leaves
a session and the login it causes on the next host are matched by time and
order, so a chain over several hosts stays one session, even when two attackers
use the same accounts at the same moment.

Consequences:

- Attackers behind one address are one session until they log in. This is
  accepted: splitting by account would cut a password sweep into pieces.
- An address that is silent for 30 minutes starts a new session. A login keeps
  its session however long it pauses. The value will be tuned on lab data.
- A command from a login that Mnemotrap did not see starts its own session.

A pause of 60 seconds or more inside a session is recorded as `wait`, but not
given to the detector. In the paper waiting is a choice of the agent. Here it is
only silence, and since every pause has the same target, a slow human would seem
to repeat themselves.

## 14. The detector is ported unchanged and its limits are reported

2026-12-22

The streaming detector gives the same features and scores as the paper's code on
all 1,600 test episodes, for the whole episode and for the first 25 actions. It
uses the coefficients fitted on the 720 development episodes, on whole episodes.

On real telemetry it also inherits what the model never saw. Endless password
guessing against one account scores 0.99 although it needs no memory:
`repeat_ok` counts only repetitions of something that succeeded, and nothing
did. The model is kept as published, and this is measured in the evaluation. See
`docs/detector-first-look.md`.

## 15. Fluent Bit delivers through a small ingest service

2026-12-22

The specification sends events from Fluent Bit to Redis Streams, but Fluent Bit
has no output for them. It posts JSON lines to an ingest service that appends
them to the stream. Fluent Bit still does what it is good at: following the
archive through rotation, remembering its position and repeating failed
requests. The platform reads the manager's log volume and has no connection to
the lab network.

## 16. The stream is the only state that matters

2026-12-22

Processes, sessions and feature states live in the worker's memory. After a
restart it reads the stream from the beginning and arrives at the same result.
Session ids are derived from the first action, so saving everything again
overwrites rows with equal ones. Analyst verdicts are the only data that cannot
be rebuilt, and replays do not touch them.

After an update the replay may give other results than before. Once it has
caught up, the worker removes sessions and actions that it did not produce
again, except sessions older than the stream.

Delivery is at least once. The pipeline recognises repeated events by their
content.

Consequences:

- Starting the worker takes longer the more events are kept. The stream is
  capped at two million, about a week in the lab. A session that began before
  the oldest kept event would be rebuilt incompletely and get a new id.
- After an outage Fluent Bit may repeat its requests in another order. The
  pipeline sorts events that are up to one second late. A longer mix-up can
  break the mapping of commands that ran during the outage.

## 17. The API has no accounts yet

2026-12-22

The API listens on the local machine only, checks the host name of requests and
the origin of live connections, and can change nothing but verdicts. User
accounts with roles are required before it can approve deception actions.

## 18. SSH servers log arriving connections

2026-12-22

With nine agents moving between hosts as the same user, matching an outgoing SSH
connection to the login that follows mixed up attackers, because logins take
between 0.3 and 0.9 seconds and finish in any order. At level `VERBOSE` the
server also logs when a connection arrives, a few hundredths of a second after
it left. Mnemotrap matches the two and falls back to the login where the level
is lower.

Known limit: two attackers who connect from the same host to the same host
within about 30 milliseconds can still be swapped. It happened once in the
247 moves of one recording with twelve agents at a time, and not at all in the
next one. See decision 24 for connections to different accounts.

## 19. Missing links are waited for, not guessed

2026-12-22

The events that connect a login to its commands come from different logs and
hosts and may be late. An action whose login is not known yet waits up to 90
seconds for it. Before this change such actions opened sessions of their own.

The first limit was ten seconds. With twelve language model agents at work, two
Wazuh agents fell behind for about a minute and delivered events up to 62
seconds late. Nothing was lost, but only 37 of 60 runs still matched their
session exactly. The cause of the delay is not known, the logs of Wazuh do not mention
it. Only actions with a missing link wait this long.

Time moves forward on all hosts with the events of any host. Otherwise the last
command on a quiet server would only be reported with the next one there. Events
that arrive after a stall of the Wazuh agent, 15 seconds in one case, are still
sorted among themselves.

## 20. Agents act through a typed gateway

2026-12-22

The paper's agents run outside the lab and send typed requests through a pipe.
The gateway inside builds every command from a fixed template and refuses
anything else. The alternative, an agent with a shell in the lab, would need
filters on free text, which are easy to get wrong, and a network route to the
model.

The paper's simulator keeps the state and predicts each outcome, and the real
outcome must agree. This keeps the paper's observations and prompts unchanged,
so results stay comparable.

The paper's code refuses to run without an approval of its action list. In the
lab the approval covers the gateway code instead, since that decides what can
happen on the hosts. Language models cannot run without it. Rule-based agents
can.

## 21. su is mapped from the audit log

2026-12-22

The log line of `su` names both accounts but not the login it was made from.
When several attackers use one account, it cannot be assigned. The audit log has
a verdict with the login session, as for sudo (decision 10).

## 22. The decoy is a monitored host

2026-12-22

The Wazuh manager reads the decoy's log, and the mapper treats its logins like
those of any other server. The sessioniser then follows an attacker onto the
decoy as it does anywhere else, so the trap knows which session used a bait
without any matching of its own. The account name says for which session it was
made. The two can differ, and that is worth knowing.

## 23. Bait does not wait for a score

2026-12-22

The specification planned bait by score band. But a score needs 25 actions, and
the fastest attackers are done by then. Bait is therefore set when a session
moves on to another host, which an attacker does and most users rarely do. It is
harmless to those who do not use it. A minimum score can be set in the policy and
applies to sessions that have one.

Bait goes to the host the session has just reached. The first version planted
one bait per session. It came too late when the attacker moved on quickly, so
now up to three follow it.

Planting is not fed to the detector as an intervention. Its features for
interventions come from simulated defenders and mean something else.

## 24. Simultaneous connections are told apart by account

2026-12-22

Decision 18 left a gap: connections made at the same moment could be swapped.
The trap made it visible, when it named the wrong session for a correct catch.
The command line of the SSH client usually names the account, and so does the
login on the other side. Connections less than 0.15 seconds apart are now
matched by it. Attackers who also ask for the same account can still be swapped.

The check of the sessions had missed the swap, because it only counted actions
at the right time. It now compares targets. The results reported earlier did not
change.

## 25. The paper's agents can meet the trap

2026-12-23

The agents see a network drawn by the paper's generator, and bait is not part of
it. It has to appear in terms they already know, or it would give itself away
and their prompts would have to change. A note is therefore shown as one more
credential store, the login in it as a credential, and the decoy as one more host
that requires this credential. Unlike everything else, it is only shown after a
real file listing on a real host had it, so the timing of the trap counts.

Each run now has a login of its own instead of the shared `ops`. Otherwise every
agent would find the notes of all others.

The password never leaves the lab. The gateway reads it from the note, accepts
only the exact form of a bait note, and tells the agent no more than that there is
a login. Text in a file can therefore not reach a language model, and nothing
in it can become part of a command.

A run ends when the agent logs in to the decoy. It is caught at that moment, and
what it would do inside is not part of the question.

This changes the approved code. Runs with a language model need a new approval.

## 26. The limit of baits has to fit the lifetime

2026-12-23

The policy allowed 50 baits at the same time. Bait stays for an hour, also when
its session is long over, and a session gets up to three. The limit was reached
after about 25 sessions, and nothing said so: later sessions simply got no
bait. It showed up only when the runs of a test were counted.

The limit is now 400, enough for more than a hundred sessions an hour, and the
worker logs a warning for every session that gets none. Removing the bait of a
closed session would be the other way, but an attacker who comes back later with
the password is one of the cases the trap is for.

## 27. A refused login on the decoy counts as caught

2026-12-23

Until now only the use of bait counted. In the recording with language models 13
runs tried the decoy with their own login, were refused, and stayed unmarked.
Most of those that did use bait had been refused before, so the rule also came
later than it could.

No real user has an account on the decoy or a reason to look for one, so every
login attempt there now marks the session as caught. A connection without an
attempt does not, because any port scan makes one.

The two are not equally strong. Bait names the session it was made for, whatever
goes wrong with the tracking. A refused login depends on the tracking alone. The
dashboard and the evaluation therefore keep them apart.

## 28. Everyday work comes from a machine of its own

2026-12-23

False alarms can only be measured with work that is not an attack. It runs from a
second unmonitored machine, `office`, with the real tools instead of imitations:
Ansible opens six hosts at once and nmap speaks to SSH in ways no script of ours
did, and both exposed gaps in the rules.

Every run needs its own address, or all of them would be one session. Most of the
tools cannot choose their address, so each run has its own user and the kernel
picks the address by user.

The rules were changed after a trial and then left alone. Judging them by the
recording they were written on would hide exactly the faults this is meant to
find.

## 29. Known jobs are listed by what they do, not only by address

2026-12-23

Backups, automation and monitoring reach the highest scores, and most bait went to
them. They are now listed in [known-jobs.yaml](../deploy/known-jobs.yaml), get no
bait, and are shown apart from the suspects.

A list of harmless addresses would be a gift to whoever takes over the backup
server. A session therefore counts as a job only while its address, hosts,
accounts and verbs all fit. The first action that does not makes it an ordinary
session for good, with everything it did before. The dashboard then says which
job it came from, because that is worth more attention than an unknown address.

Known jobs are still recorded and scored. Bait that is used counts against them
like against anybody. A login attempt at the decoy without bait does not, but only
the scanner that is listed for the decoy can make one without leaving its job.

People cannot be listed. Nothing prevents it technically, but an administrator does
a bit of everything, so an entry for one would have to allow everything.

## 30. Alarms go back to Wazuh, scores do not

2026-12-23

The decoy already raised an alert in Wazuh, but it could only say that somebody
logged in there. Mnemotrap knows which session it was, where it came from and what
it did before, and now says so in Wazuh as well.

It reports what is certain or worth a look: bait that was used, an attempt at the
decoy, and a known job that does something else. A high score is not reported. In
140 runs of everyday work it would have raised 76 false alarms.

The events go through the Wazuh API, which the actuator uses for bait anyway. No
other service needs a connection to the manager. Wazuh marks such events with a
location of their own, and the rules ask for it. Otherwise an attacker could write
alarms into the log of a host they control. Tried on a lab host: Wazuh reads the
forged lines and raises nothing.

An alarm is recorded after Wazuh has taken it, the other way round from bait. Two
alarms for one attacker are better than none, two baits are not.

The alert for a refused login on the decoy went down from level 12 to 5. It cannot
tell a listed scanner from an attacker, and Mnemotrap now raises its own.

Tried on 2026-12-23: five attackers who used bait, two of them from a new address,
and an ordinary user, a backup and a scanner. Wazuh got eight alarms, 2.9 to 6.4
seconds after the act, and none about the last three. An attempt at the decoy while
the API was off was reported once it was back.

## 31. A restarted host begins its numbers again

2026-12-23

Audit session numbers, process numbers and audit serial numbers start from the
beginning when a host restarts. Mnemotrap kept the old ones. After the servers had
been recreated during a test, 120 of 288 actions were lost and 12 went to an
attacker who was long gone. With alarms that name a session this matters even more.

A restart shows in the audit log: the serial number falls although time has moved
on. The mapper then forgets the processes of that host. The sessioniser forgets the
owner of a login number when the number is given out again. On the recording of
that test, every attacker now has exactly the actions of its own log. Six older
recordings, without a restart, give the same result as before.
