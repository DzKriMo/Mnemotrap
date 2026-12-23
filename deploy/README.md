# Platform

```
Wazuh archive -> Fluent Bit -> ingest -> Redis stream -> worker -> PostgreSQL -> API and dashboard
```

| Service | Job |
| --- | --- |
| `fluent-bit` | Follows the manager's archive file and posts new events |
| `ingest` | Appends them to a Redis stream |
| `worker` | Maps events to actions, groups sessions, scores them |
| `actuator` | Plants and removes bait through the Wazuh API, see [the trap](../docs/trap.md) |
| `api` | Serves the dashboard, a REST API and live updates |

## Use

Start the lab first (`lab/lab.sh up`), because the platform reads its log volume.

```
deploy/platform.sh up
```

The dashboard is at http://localhost:8420, the API description at
http://localhost:8420/docs. Set `MNEMOTRAP_PORT` to use another port. The first
start writes a random database password to `deploy/.env`, which is not in the
repository.

Before the lab is stopped, run `deploy/platform.sh reset`. It removes all bait
from the hosts and deletes the data. Otherwise old and new sessions are shown
together, and the platform keeps reading the log of a lab that is gone.

## The trap

The trap is off at first. Switch it on in the dashboard under Trap, or choose
the dry run to see what it would do. [policy.yaml](policy.yaml) says when bait is
planted and on which hosts that needs approval.

## Known jobs

[known-jobs.yaml](known-jobs.yaml) lists backups, scanners and other jobs that run
on schedule. They get no bait and are shown apart from the attack sessions, for as
long as they do only what the list says
([decision 29](../docs/decisions.md)). The file describes the jobs of the lab.
Restart the worker after a change:

```
docker compose -f deploy/compose.yaml restart worker
```

It reads the stream again and judges the earlier sessions by the new list. That
takes about a minute for 90,000 events, and the dashboard is incomplete until then.
Bait that is already in place stays until its lifetime is over.

## Checking it

A running system must give the same result as an offline replay of the same
events:

```
lab/lab.sh export data/live
python -m mnemotrap.evaluation.live data/live/archives.json --inventory lab/inventory.yaml
```

On 2026-12-22 this held for six parallel attackers (6 sessions, 206 actions,
3,391 events) while the worker, the ingest service and Redis were each killed
once during the attack.
