"""Pin the administrator's existing local image IDs. No pull or network listener."""
from install import BASE,remote,install
import json,re,sys

def setup(host):
    if not re.fullmatch('[A-Za-z0-9.-]+',host):raise ValueError('host')
    images={}
    for engine,tag in [('postgres','postgres:16-alpine'),('mongo','mongo:7.0.43-jammy'),('mysql','mysql:8.4')]:
        pin=remote(host,"docker image inspect -f '{{.Id}}' "+tag+" 2>/dev/null || true")
        if re.fullmatch('sha256:[0-9a-f]{64}',pin):images[engine]=pin
    debian=remote(host,"docker image inspect -f '{{.Id}}' postgres:16-bookworm 2>/dev/null || true")
    if re.fullmatch('sha256:[0-9a-f]{64}',debian):
        images['postgres']=[debian]+([images['postgres']] if 'postgres' in images else [])
    if not images:raise ValueError('missing recovery images')
    py=remote(host,'command -v python3 || command -v python')
    if py not in ('/usr/bin/python3','/usr/bin/python'):raise ValueError('interpreter')
    remote(host,'umask 077; mkdir -p /etc/owndock-pair; cp -n /usr/local/bin/od-control-store /etc/owndock-pair/store.before-restore')
    install(host,'/etc/owndock-pair/restore-images.json',json.dumps(images).encode())
    remote(host,'mkdir -p /usr/local/lib/owndock')
    for f in ('peer_pitr.py','peer_restore.py','expire_pitr.py'):
        install(host,'/usr/local/lib/owndock/'+f,(BASE/f).read_bytes(),'644')
    for src,dst in [('peer_restore.py','od-peer-restore'),('restore-relay','od-restore-relay')]:
        install(host,'/usr/local/bin/'+dst,(BASE/src).read_bytes(),'644')
        remote(host,py+' -Es -m py_compile /usr/local/bin/'+dst)
    for name in ('od-restore.socket','od-restore@.service','od-pitr-expire.timer','od-pitr-expire.service'):
        install(host,'/etc/systemd/system/'+name,(BASE/name).read_text().replace('/usr/bin/python ',py+' ').encode(),'644')
    remote(host,'systemctl daemon-reload && systemctl enable --now od-restore.socket od-pitr-expire.timer')
    install(host,'/usr/local/bin/od-control-store',(BASE/'control-store').read_text().replace('/usr/bin/python ',py+' ').encode(),'755')
    print(sorted(images))
if __name__=='__main__':setup(sys.argv[1])
