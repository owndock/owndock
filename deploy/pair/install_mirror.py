import re,sys,subprocess,os
from pathlib import Path
from install import install,remote,BASE

def setup(src,dst,binary,*volumes):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',x) for x in [src,dst]):
        raise ValueError('invalid peers')
    if not 1<=len(volumes)<=8 or not all(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}',v) for v in volumes):
        raise ValueError('invalid volumes')
    key='/etc/owndock-pair/mirror.key'
    remote(src,'umask 077; test -s '+key+' || openssl rand -hex 32 >'+key)
    # Transfer only the repository password, never SSH identities.
    if remote(dst,'test -s '+key+' && echo ready || echo missing')=='missing':
        install(dst,key,(remote(src,'cat '+key)+'\n').encode())
    if remote(src,'sha256sum '+key)!=remote(dst,'sha256sum '+key):
        raise ValueError('key mismatch')
    install(src,'/usr/local/bin/od-mirror-restic',Path(binary).read_bytes(),'700')
    install(src,'/usr/local/bin/owndock-pair-export',(BASE/'export').read_bytes(),'755')
    install(src,'/etc/owndock-pair/mirror.volumes',('\n'.join(volumes)+'\n').encode())
    install(src,'/usr/local/bin/od-mirror-source',(BASE/'mirror-source').read_bytes(),'700')
    install(dst,'/usr/local/bin/od-mirror-pull',(BASE/'mirror-pull.py').read_bytes(),'700')
    install(dst,'/usr/local/bin/od-mirror-restore',(BASE/'mirror-restore.py').read_bytes(),'700')
    for host,mode,cmd in [(src,'source','/usr/local/bin/od-mirror-source'),(dst,'pull','/usr/bin/python3 /usr/local/bin/od-mirror-pull')]:
        unit='/etc/systemd/system/od-mirror-'+mode
        install(host,unit+'.service',('[Unit]\nAfter=docker.service\n[Service]\nType=oneshot\nNice=15\nTimeoutStartSec=60min\nExecStart='+cmd+'\n').encode(),'644')
        install(host,unit+'.timer',b'[Timer]\nOnBootSec=3min\nOnUnitInactiveSec=5min\n[Install]\nWantedBy=timers.target\n','644')
        remote(host,'systemctl daemon-reload')
if __name__=='__main__':setup(*sys.argv[1:])
