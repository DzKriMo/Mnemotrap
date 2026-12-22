# Platform

```
Wazuh archive -> Fluent Bit -> ingest -> Redis stream -> worker -> PostgreSQL -> API and dashboard
```

| Service | Job |
| --- | --- |
| `fluent-bit` | Follows the manager's archive file and posts new events |
| `ingest` | Appends them to a Redis stream |
| `worker` | Maps events to actions, groups sessions, scores them |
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

When the lab is recreated, run `deploy/platform.sh reset` before starting the
platform again. Otherwise old and new sessions are shown together.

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
