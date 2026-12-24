#!/bin/bash
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
export RESTIC_REPOSITORY=$work/test RESTIC_PASSWORD_FILE=$work/key GOMAXPROCS=1 GOMEMLIMIT=80MiB
r(){ "${RESTIC_BIN:-restic}" --no-cache "$@"; }
openssl rand -hex 32 >key
r init >/dev/null
mkdir vol
for i in {10..25}; do echo "$i" >vol/v; r backup --quiet --time "2026-01-01 01:$i:00" --tag online vol;done
r backup --quiet --time "2025-01-01 01:00:00" --tag fenced vol
r forget --tag online --keep-tag fenced --group-by paths --keep-last 12 --keep-hourly 24 --keep-daily 7 --keep-weekly 4 --keep-monthly 3 --prune >/dev/null
r check --read-data|tail -1
r snapshots --json|python -c '
import json,sys
s=json.load(sys.stdin)
minutes=sorted(int(x["time"][14:16]) for x in s if x["tags"]==["online"])
print(minutes)
# Restic may also retain the oldest sample until calendar buckets fill.
assert minutes[-12:]==list(range(14,26)) and len(minutes)<16
assert sum("fenced" in v["tags"] for v in s)==1'
