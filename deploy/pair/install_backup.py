"""Install a dedicated read-only exporter on source and pull timer on destination."""
from install import BASE, remote, install, replace_peer_key
import re
import sys

def setup(source,destination):
    assert source!=destination
    for name in [source,destination]:
        if not re.fullmatch('[a-zA-Z0-9.-]+',name):raise ValueError('invalid alias')
    key=remote(destination,"""set -e
test -x /usr/local/bin/owndock-restic
test -e /etc/owndock-pair/export || ssh-keygen -q -t ed25519 -N '' -f /etc/owndock-pair/export
cat /etc/owndock-pair/export.pub""")
    key=' '.join(key.split()[:2])
    if not re.fullmatch('ssh-ed25519 [A-Za-z0-9+/=]+',key):raise ValueError('invalid export key')
    install(source,'/usr/local/bin/owndock-pair-export',(BASE/'export').read_bytes(),'755')
    remote(source,"""set -e
chmod 711 /var/lib/owndock-pair
install -d -m750 -g od-peer /var/lib/owndock-pair/export /var/lib/owndock-pair/export/volume
install -m640 -g od-peer /etc/owndock-pair/service.json /var/lib/owndock-pair/export/service.json
""")
    path='/var/lib/owndock-peer/.ssh/authorized_keys'
    keys=replace_peer_key(remote(source,'cat '+path),'/usr/local/bin/owndock-pair-export',key)
    install(source,path,keys,'644')
    install(destination,'/usr/local/bin/owndock-pair-backup',(BASE/'backup').read_bytes(),'700')
    for f in BASE.glob('owndock-pair-backup.*'):
        install(destination,'/etc/systemd/system/'+f.name,f.read_bytes(),'644')
    print(remote(destination,"""set -e
systemctl daemon-reload
test -f /var/lib/owndock-pair/repository/config || /usr/local/bin/owndock-pair-backup init
systemctl start owndock-pair-backup.service
systemctl enable --now owndock-pair-backup.timer"""))
if __name__=='__main__':setup(*sys.argv[1:])
