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
    for unit in ('od-cloud-capacity.service','od-capacity-link.service'):
        install(src,'/etc/systemd/system/'+unit,(BASE/unit).read_bytes(),'644')
    remote(src,'set -e; systemctl daemon-reload; '
           'if systemctl cat od-cloud-capacity.timer >/dev/null 2>&1; then systemctl disable --now od-cloud-capacity.timer; fi; '
           'systemctl enable --now od-capacity-link.service; systemctl enable od-cloud-capacity.service; '
           'systemctl restart od-cloud-capacity.service; systemctl is-active od-cloud-capacity.service')
if __name__=='__main__':setup(*sys.argv[1:])
