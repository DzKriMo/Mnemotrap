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
