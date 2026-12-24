#!/bin/bash
# Paired control installation. Run after preparing the HTTP-only candidate.
set -euo pipefail
base=/opt/owndock-control
cd "$base"
exec 9>/run/od-api-roll/switch.lock
flock -n 9
exec 8>>/var/lib/owndock-control/maintenance.lock
flock -n 8
mode=${1:-check}
[[ $mode == check || $mode == apply ]]
test ! -e /var/lib/owndock-control/ops/request.json
test ! -e /var/lib/owndock-control/cloud-claim
test ! -e /var/lib/owndock-control/ops/migration-running.json
test "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -gt 445000
test "$(systemctl show od-api-bridge -p NRestarts --value)" = 0
bridge=$(systemctl show od-api-bridge -p MainPID --value)
test "$bridge" -gt 1
test "$base/server.pitr-stage" -ef "/proc/$bridge/exe"
if nft list table ip od_api_roll >/dev/null 2>&1;then echo 'unexpected redirect';exit 1;fi
probe(){ curl --noproxy '*' --max-time 6 --connect-timeout 1 -fsS "$@"; }
version(){ probe --interface "$1" "http://127.0.0.1:$2/api/v1/meta/version"; }
candidate=$(version 127.0.0.1 18081)
old=$(version 127.0.0.2 18000)
probe http://127.0.0.1:18081/readyz
probe http://127.0.0.1:18000/readyz
test "$(curl --max-time 6 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/api/v1/projects)" = 401
if [ "$mode" = apply ];then
 test "$(ss -Htn state established 'sport = :18443'|wc -l)" -ge 2
 test ! server -ef server.pitr-stage
 test server -ef "/proc/$(systemctl show owndock-control -p MainPID --value)/exe"
 test server -ef server.roll-previous || ln server server.roll-previous
 test server.pitr-stage -ef server.roll-next || ln server.pitr-stage server.roll-next
fi
swapped=0
cleanup(){
 local rc=$?
 trap - EXIT
 set +e
 if ((rc && swapped));then
    echo 'restoring previous binary'
    mv -f server.roll-previous server
    systemctl restart owndock-control
    for i in {1..40};do
      if probe --interface 127.0.0.2 http://127.0.0.1:18000/readyz 2>/dev/null;then break;fi
      sleep 1
    done
 fi
 if probe --interface 127.0.0.2 http://127.0.0.1:18000/readyz;then
    nft delete table ip od_api_roll || exit 3
 else
    echo 'primary unhealthy, temporary listener retained'
    exit 2
 fi
 exit "$rc"
}
nft -f - <<'RULES'
add table ip od_api_roll
add chain ip od_api_roll local { type nat hook output priority -105; policy accept; }
add rule ip od_api_roll local ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport 18000 counter dnat to 127.0.0.1:18081
RULES
trap cleanup EXIT
test "$(version 127.0.0.1 18000)" = "$candidate"
test "$(version 127.0.0.2 18000)" = "$old"
nft list chain ip od_api_roll local |grep -E 'packets [1-9]'
if [[ "$mode" = check ]];then sleep 2;exit 0;fi
# Allow idle keepalives. Graceful shutdown drains remaining active HTTP requests.
queues_empty(){ ss -Htn state established 'sport = :18000' | awk '$1+0>0 || $2+0>0 {exit 1}'; }
for i in {1..40};do
 queues_empty && break
 sleep 0.5
done
queues_empty
test ! -e /var/lib/owndock-control/ops/request.json
test ! -e /var/lib/owndock-control/cloud-claim
test "$(systemctl show od-api-bridge -p MainPID --value)" = "$bridge"
probe http://127.0.0.1:18000/readyz
swapped=1
mv -f server.roll-next server
systemctl restart owndock-control
for i in {1..20};do
 if probe --interface 127.0.0.2 http://127.0.0.1:18000/readyz 2>/dev/null;then break;fi
 sleep 0.5
done
test "$(version 127.0.0.2 18000)" = "$candidate"
for i in {1..40};do
 test "$(ss -Htn state established 'sport = :18443'|wc -l)" -ge 2 && break
 sleep 1
done
test "$(ss -Htn state established 'sport = :18443'|wc -l)" -ge 2
probe --interface 127.0.0.2 http://127.0.0.1:18000/readyz
mv -T server.roll-previous "server.before-$(date -u +%Y%m%dT%H%M%SZ)-$$"
