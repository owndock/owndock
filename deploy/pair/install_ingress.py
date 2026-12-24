"""Install companion private listeners without replacing active fleet processes."""
from install import install,remote
from pathlib import Path
import sys,re

def setup(binary,primary,peer):
    if primary==peer or not all(re.fullmatch('[a-zA-Z0-9.-]+',n) for n in (primary,peer)):
        raise ValueError('two SSH aliases required')
    for h in (peer,primary):
        rules='/var/lib/owndock-control/ops/pair-rules.json' if h==primary else '/var/lib/owndock-pair/pair-rules.json'
        remote(h,'test -r '+rules+' && systemctl is-active od-fleet')
        install(h,'/usr/local/bin/od-ingress',Path(binary).read_bytes(),'755')
        unit="""[Unit]
After=od-fleet.service
[Service]
ExecStart=/usr/local/bin/od-ingress """+rules+"""
Environment=GOMEMLIMIT=20MiB GOMAXPROCS=1
MemoryLimit=40M
TasksMax=48
OOMScoreAdjust=400
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=full
PrivateTmp=yes
CapabilityBoundingSet=
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
"""
        if h==primary:unit=unit.replace("[Service]","[Service]\nUser=od-control")
        install(h,'/etc/systemd/system/od-ingress.service',unit.encode(),'644')
        print(h,remote(h,'systemctl daemon-reload && systemctl enable --now od-ingress && systemctl is-active od-ingress'))
if __name__=='__main__':setup(*sys.argv[1:])
