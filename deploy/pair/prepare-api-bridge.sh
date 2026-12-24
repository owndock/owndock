#!/bin/bash
set -euo pipefail
cd /opt/owndock-control
test "$(stat -c %U server.pitr-stage)" = root
test "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -gt 570000
test "$(systemctl is-active owndock-control)" = active
test ! -e /run/od-api-roll
test -z "$(ss -Hltn 'sport = :18081')"
umask 077
install -d -o root -g od-control -m 750 /run/od-api-roll
python3 - <<'PY'
from pathlib import Path
import grp,os
s=Path('/var/lib/owndock-control/launch.py').read_text()
old="os.execv('/opt/owndock-control/server',"
if s.count(old)!=1:raise ValueError('unexpected launcher')
dest=Path('/run/od-api-roll/bridge.py')
dest.write_text(s.replace(old,"os.execv('/opt/owndock-control/server.pitr-stage',"))
os.chown(str(dest),0,grp.getgrnam('od-control').gr_gid)
dest.chmod(0o640)
PY
systemctl daemon-reload
systemctl start od-api-bridge
for i in {1..30};do
 if curl -fsS --max-time 1 http://127.0.0.1:18081/readyz 2>/dev/null;then
   curl -fsS http://127.0.0.1:18081/api/v1/meta/version
   echo
   systemctl show od-api-bridge -p MainPID -p MemoryCurrent
   exit 0
 fi
 sleep 1
done
systemctl stop od-api-bridge
exit 1
