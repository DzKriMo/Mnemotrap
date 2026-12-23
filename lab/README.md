# Lab

An isolated network with a Wazuh manager, six Linux hosts, an attacker machine
and an office from where people and scheduled jobs do ordinary work. Nothing in it
can reach the internet.

| Machine | Address | Role |
| --- | --- | --- |
| `wazuh` | 10.77.0.5 | Wazuh manager, archives every event |
| `web-01` | 10.77.0.11 | Web server, holds the backup job credentials |
| `file-01` | 10.77.0.12 | File server, holds the protected data |
| `jump-01` | 10.77.0.13 | Jump host with a weak account, the way in |
| `app-01`, `db-01`, `mail-01` | 10.77.0.14 to 16 | More hosts for the agent scenarios |
| `vault-01` | 10.77.0.20 | Decoy, a fake SSH server that only bait leads to |
| `attacker` | 10.77.0.100 to 250 | Runs the attacks, not monitored |
| `office` | 10.77.1.1 to 223 | Everyday work, not monitored |

The hosts are Debian guests under KVM, each with its own auditd and Wazuh
agent ([decision 1](../docs/decisions.md)). Recreating a host resets it.

## Requirements

- Docker with Compose, and about 4 GB of free memory
- A CPU with virtualisation enabled. On Windows, Docker Desktop with the WSL2
  backend works; `lab.sh` loads the KVM module and runs from Git Bash or WSL.

## Use

```
lab/lab.sh up
lab/lab.sh attack all        # or heldout, parallel, or one attack by name
lab/lab.sh export data/raw
lab/lab.sh down
```

`export` writes three files. `archives.json` holds the raw Wazuh events.
`steps.jsonl` is the attacker's own log of what it did, and serves as ground
truth for the mapper. `runs.jsonl` says which everyday work came from which
address.

| Attack | What it does |
| --- | --- |
| `scan` | Probes ports 22, 80 and 445 on every host from outside |
| `bruteforce` | Tries three passwords on three accounts of `jump-01` |
| `recon` | Logs in with a known password and looks around |
| `pivot` | Probes other hosts from `jump-01` |
| `privilege` | Tries `sudo` and `su`, with and without the right to |
| `lateral` | Follows the credential chain `jump-01`, `web-01`, `file-01` |
| `fileread` | Follows the chain and reads protected files |

Four more attacks form the held-out set: `survey`, `probe`, `harvest` and
`vault`. They measure the mapper and are not used to develop it.

`parallel` runs three longer attacks, two of each at the same time and each from
its own address: `explorer` never repeats what worked, `looper` replays a fixed
list, `hammer` guesses passwords for one account.

`python traps.py` in the attacker container runs attackers that read notes and use
the passwords in them. They test [the trap](../docs/trap.md).

The agents of the paper run in this lab too, see [agents](agents/README.md).

## Everyday work

```
lab/lab.sh everyday                            # 20 runs of each kind
lab/lab.sh everyday --only admin --runs 3
```

| Activity | What it does |
| --- | --- |
| `admin` | A person at a terminal works through tickets on two to four servers, with sudo, pauses and typing errors in the password |
| `developer` | Uploads a web page several times and looks at the result |
| `backup` | Copies `/etc`, `/home` and `/srv` of every server with rsync |
| `automation` | An Ansible playbook brings every server to the same state |
| `monitoring` | Logs in to every server three times for the same five checks |
| `scanner` | nmap lists ports and versions in the whole network, the decoy included |
| `login_scanner` | nmap also tries nine default logins on every server |
| `intruder` | Not everyday work, only with `--only intruder`: somebody on the backup machine looks around with the backup's login |

Every run has its own address, as if it happened on another day. Each activity has
a range of them, so that the jobs can be [listed](../deploy/known-jobs.yaml). The tools are the
real ones. The work of people is made up of typical tickets
([people.py](office/people.py)), typed into a real terminal in random order. It is
used to measure [false alarms](../docs/false-alarms.md).

## Wazuh's dashboard

`lab/lab.sh up dashboard` also starts Wazuh's indexer and dashboard, on
http://localhost:5601 with the user `admin` and the password `admin`. They need
about 2 GB more memory and 5 GB of disk. Mnemotrap does not use them. They show
what Wazuh reports about the same attacks.

The dashboard is the one container with a second network, so that a browser on
this machine can reach it. The other machines still have no way out.

The passwords in this directory are fixtures. They exist only on this network.
