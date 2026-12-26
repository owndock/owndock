from install import BASE, remote, install
import json,re,sys

def setup(src,dst,org,control,peer):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',n) for n in (src,dst)):
        raise ValueError('bad aliases')
    if control==peer or not all(re.fullmatch('[0-9a-f]{32}',n) for n in (org,control,peer)):
        raise ValueError('invalid identity')
    install(dst,'/usr/local/bin/owndock-pair-export',(BASE/'export').read_bytes(),'755')
    install(src,'/etc/owndock-pair/capacity.json',json.dumps(dict(org=org,control=control,peer=peer)).encode())
    for path in [BASE/'guard.py',BASE/'cloud_ops.py',BASE/'cloud_capacity.py',BASE.parent/'capacity.py']:
        install(src,'/opt/owndock-control/'+path.name,path.read_bytes(),'644')
    install(src,'/etc/systemd/system/od-cloud-capacity.service',b'''[Unit]
After=docker.service
[Service]
WorkingDirectory=/var/lib/owndock-control
ExecStart=/usr/bin/python3 /opt/owndock-control/cloud_capacity.py
Type=oneshot
TimeoutStartSec=15
OOMScoreAdjust=600
MemoryMax=48M
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
UMask=0077
[Install]
WantedBy=multi-user.target
''','644')
    install(src,'/etc/systemd/system/od-capacity-link.service',(BASE/'od-capacity-link.service').read_bytes(),'644')
    install(src,'/etc/systemd/system/od-cloud-capacity.timer',(BASE/'od-cloud-capacity.timer').read_bytes(),'644')
    remote(src,'systemctl daemon-reload && systemctl disable --now od-cloud-capacity.service && systemctl enable --now od-capacity-link.service od-cloud-capacity.timer && systemctl restart od-cloud-ops')
if __name__=='__main__':setup(*sys.argv[1:])
