"""Local expiry even when the control machine is offline."""
import sys,re,time,os
sys.path.insert(0,'/usr/local/lib/owndock')
import peer_pitr
from peer_restore import docker,check_space
os.umask(0o077)
for name in docker('ps','-a','--filter','label='+peer_pitr.OWNER,'--format','{{.Names}}').decode().splitlines():
    if not re.match(r'^od-recovery-[0-9a-f]{32}\Z',name):continue
    key=name[-32:]
    row=peer_pitr.query(docker,key)
    if row and row[2]<=int(time.time()):
        peer_pitr.operate(dict(id=key,op='expire'),None,docker,check_space)
