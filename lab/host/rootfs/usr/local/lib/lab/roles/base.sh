#!/bin/bash
# What every host has for the agent scenarios: an operations account to log in
# with, and empty places for the content that each run brings along
# (lab/agents/scenario.py).
set -euo pipefail
. /usr/local/lib/lab/common.sh

add_account ops "0ps-Lab-Acc3ss"
mkdir -p /srv/www
watch_path /srv/range
