#!/bin/bash
set -eu
cd /run/od-api-roll
exec 7>monitor.lock
flock -n 7
if test -e end; then mv end end.$$.last; mv probe.json probe.$$.json; fi
python3 api-probe.py >probe.json &
pid=$!
finish(){
 rc=$?
 trap - EXIT
 sleep 5
 touch end
 wait "$pid"
 cat probe.json
 python3 -c 'import json,sys; d=json.load(open("probe.json")); sys.exit(1 if d["failures"] or not d["count"] else 0)'
 exit "$rc"
}
trap finish EXIT
sleep 2
kill -0 "$pid"
bash roll-api.sh apply
curl -fsS --max-time 6 http://127.0.0.1:18000/api/v1/meta/version
