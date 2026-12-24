"""Stage both binaries, update each private route pool separately and probe it."""
from install import remote,install
from routes import link
from pathlib import Path
import sys,re,hashlib

def upgrade(binary,src,dst):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',h) for h in (src,dst)):
        raise ValueError('bad nodes')
    data=Path(binary).read_bytes()
    for host,peer in [(src,dst),(dst,src)]:
        if remote(host,'systemctl is-active od-link-20993.socket || true')!='active':
            link(host,peer,20993,20992)
        install(host,'/usr/local/bin/od-fleet.next',data,'755')
        if remote(host,'sha256sum /usr/local/bin/od-fleet.next').split()[0]!=hashlib.sha256(data).hexdigest():
            raise ValueError('binary checksum failed')
    for host in (dst,src):
        print(host,remote(host,"""set -e; cd /usr/local/bin
cp -p od-fleet od-fleet.previous
mv od-fleet.next od-fleet
systemctl restart od-fleet
for i in {1..15}; do
 sleep 2
 if systemctl is-active --quiet od-fleet && ss -lnt |grep -q '127.0.0.1:20992 ';then echo ready; exit;fi
done
mv od-fleet.previous od-fleet; systemctl restart od-fleet; exit 1"""),flush=True)
if __name__=='__main__':upgrade(*sys.argv[1:])
