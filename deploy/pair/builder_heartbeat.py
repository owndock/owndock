"""Report only the retained local builder. No commands or jobs are pulled."""
import json,shutil,subprocess,time

import re,sys
if len(sys.argv)!=2 or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',sys.argv[1]):
    raise SystemExit('Supply a control host SSH alias')
host=sys.argv[1]

def report():
    proc=subprocess.run(['launchctl','list','local.owndock.worker'],stdout=subprocess.PIPE)
    usage=shutil.disk_usage('.')
    data=dict(updated=int(time.time()),probes={'Build Worker':int(b'"PID" =' not in proc.stdout)},disks={'Build host':round(usage.used*100/usage.total)})
    subprocess.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','root@'+host,
      "runuser -u od-control -- sh -ec 'umask 077; cd /var/lib/owndock-control/ops; cat >builder.tmp; mv builder.tmp builder-pulse.json'"],
      input=json.dumps(data).encode(),check=True,timeout=12)

while True:
    try:report()
    except (OSError,subprocess.SubprocessError):pass
    time.sleep(30)
