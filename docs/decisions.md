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
