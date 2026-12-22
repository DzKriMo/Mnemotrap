# Lab

An isolated network with a Wazuh manager, six Linux hosts and an attacker
machine. Nothing in it can reach the internet.

| Machine | Address | Role |
| --- | --- | --- |
| `wazuh` | 10.77.0.5 | Wazuh manager, archives every event |
| `web-01` | 10.77.0.11 | Web server, holds the backup job credentials |
| `file-01` | 10.77.0.12 | File server, holds the protected data |
| `jump-01` | 10.77.0.13 | Jump host with a weak account, the way in |
| `app-01`, `db-01`, `mail-01` | 10.77.0.14 to 16 | More hosts for the agent scenarios |
| `vault-01` | 10.77.0.20 | Decoy, a fake SSH server that only bait leads to |
| `attacker` | 10.77.0.100 to 250 | Runs the attacks, not monitored |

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

`export` writes two files. `archives.json` holds the raw Wazuh events.
`steps.jsonl` is the attacker's own log of what it did, and serves as ground
truth for the mapper.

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

## Wazuh's dashboard

`lab/lab.sh up dashboard` also starts Wazuh's indexer and dashboard, on
http://localhost:5601 with the user `admin` and the password `admin`. They need
about 2 GB more memory and 5 GB of disk. Mnemotrap does not use them. They show
what Wazuh reports about the same attacks.

The dashboard is the one container with a second network, so that a browser on
this machine can reach it. The other machines still have no way out.

The passwords in this directory are fixtures. They exist only on this network.
