from install import BASE, install, remote
import sys,re
def setup(src,dst):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',n) for n in (src,dst)):
        raise ValueError('bad aliases')
    remote(dst,'set -e; cd /var/lib; install -d -o root -g od-peer -m710 owndock-seals owndock-seals/verified; install -d -o od-peer -m700 owndock-seals/inbox')
    install(dst,'/usr/local/bin/od-seal-inbox',(BASE/'seal-inbox').read_bytes(),'700')
    install(dst,'/usr/local/bin/od-control-store',(BASE/'control-store').read_bytes(),'755')
    install(dst,'/etc/systemd/system/od-seal-inbox.service',b'''[Service]
Type=oneshot
ExecStart=/usr/local/bin/od-seal-inbox
TimeoutStartSec=40
''','644')
    install(dst,'/etc/systemd/system/od-seal-inbox.path',b'''[Path]
PathChanged=/var/lib/owndock-seals/inbox
[Install]
WantedBy=multi-user.target
''','644')
    remote(dst,'systemctl daemon-reload && systemctl enable --now od-seal-inbox.path')
    for path in (BASE.parent/'audit_seal.py',BASE/'resilience.py',BASE/'cloud_events.py'):
        install(src,'/opt/owndock-control/'+path.name,path.read_bytes(),'644')
    remote(src,'cd /var/lib/owndock-control && touch cloud-events/enable-audit-seal && systemctl start --no-block od-cloud-audit')
if __name__=='__main__':setup(*sys.argv[1:])
