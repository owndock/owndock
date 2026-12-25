"""Install using existing trusted admin SSH aliases. No private keys leave a host."""
import ipaddress
import json
import pathlib
import re
import socket
import subprocess
import sys

BASE = pathlib.Path(__file__).resolve().parent
def remote(host, command, data=None):
    return subprocess.check_output(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','root@'+host,command],input=data,timeout=90).decode().strip()

def install(host, path, data, mode='600'):
    remote(host,'set -e; umask 077; cat > '+path+'.new; chmod '+mode+' '+path+'.new; mv -f '+path+'.new '+path,data)

def replace_peer_key(previous, command, public_key):
    allowed = ['/usr/local/bin/owndock-pair stream', '/usr/local/bin/od-control-store', '/usr/local/bin/owndock-pair-export',
               '/usr/bin/socat STDIO TCP4:127.0.0.1:18443', '/usr/bin/socat STDIO TCP4:127.0.0.1:15098']
    for entry in previous.splitlines()+[command]:
        match=re.search(r'(?:^|^restrict,command=")(/usr/local/bin/od-route relay (3100|9090|19610|2[0-3][0-9]{3}))(?:" |$)',entry)
        if match and match[1] not in allowed:
            allowed.append(match[1])
    keys = {}
    for line in previous.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'restrict,command="([^"]+)" (ssh-ed25519 [A-Za-z0-9+/=]+)', line)
        if not match or match[1] not in allowed or match[1] in keys:
            raise ValueError('unexpected peer key')
        keys[match[1]] = match[2]
    if command not in allowed or not re.fullmatch('ssh-ed25519 [A-Za-z0-9+/=]+', public_key):
        raise ValueError('invalid peer key')
    keys[command] = public_key
    if allowed[0] not in keys:
        raise ValueError('install pair first')
    return ''.join(f'restrict,command="{cmd}" {keys[cmd]}\n' for cmd in allowed if cmd in keys).encode()

def main(binary, left, right, application):
    if left==right or not re.fullmatch('[0-9a-f]{32}',application):
        raise ValueError('invalid pair')
    hosts=[left,right]
    configs={}
    keys={}
    for host in hosts:
        if not re.fullmatch('[a-zA-Z0-9.-]+',host): raise ValueError('invalid alias')
        raw=remote(host,"docker ps -q --filter label=net.owndock.application_id="+application)
        if not re.fullmatch('[0-9a-f]{12}',raw):raise ValueError('expected one primary per host')
        v=json.loads(remote(host,"docker inspect --format '{{json .}}' "+raw))
        labels=v['Config']['Labels']
        if v['Mounts'] or v['Config']['Volumes'] or v['HostConfig']['NetworkMode']!='bridge':
            raise ValueError('requires a stateless bridge container')
        configs[host]={k:labels['net.owndock.'+k.lower()+'_id'] for k in ('Project','Application','Environment')}
        configs[host].update(Target=labels['net.owndock.runtime_target_id'],Image=v['Image'],Health='/',Port=8080)
        remote(host,"""set -e
install -d -m700 /etc/owndock-pair
install -d -m711 /var/lib/owndock-pair
getent passwd od-peer >/dev/null || useradd -r -m -d /var/lib/owndock-peer -s /bin/sh od-peer
test "$(getent passwd od-peer|cut -d: -f6)" = /var/lib/owndock-peer
chown root:root /var/lib/owndock-peer
chmod 755 /var/lib/owndock-peer
install -d -m755 /var/lib/owndock-peer/.ssh
test -e /etc/owndock-pair/peer || ssh-keygen -q -t ed25519 -N '' -f /etc/owndock-pair/peer""")
        keys[host]=remote(host,'cat /etc/owndock-pair/peer.pub /etc/ssh/ssh_host_ecdsa_key.pub').splitlines()
    for key in ('Project','Application','Image'):
        if configs[left][key]!=configs[right][key]:raise ValueError('mismatched '+key)
    for host,peer in [(left,right),(right,left)]:
        peer_ip=str(ipaddress.IPv4Address(socket.gethostbyname(peer)))
        user,server=[' '.join(v.split()[:2]) for v in keys[peer]]
        if not all(re.fullmatch('(?:ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/=]+',v) for v in [user,server]):raise ValueError('bad public key')
        install(host,'/usr/local/bin/owndock-pair',pathlib.Path(binary).read_bytes(),'755')
        install(host,'/etc/owndock-pair/service.json',json.dumps(configs[host]).encode())
        install(host,'/etc/owndock-pair/known_hosts',(peer_ip+' '+server+'\n').encode())
        install(host,'/etc/owndock-pair/ssh',f"""Host peer
 HostName {peer_ip}
 User od-peer
 IdentityFile /etc/owndock-pair/peer
 IdentitiesOnly yes
 UserKnownHostsFile /etc/owndock-pair/known_hosts
 StrictHostKeyChecking yes
 BatchMode yes
 ConnectTimeout 3
 ServerAliveInterval 5
 ServerAliveCountMax 2
""".encode())
        auth='/var/lib/owndock-peer/.ssh/authorized_keys'
        previous=remote(host,'if test -f '+auth+'; then cat '+auth+'; fi')
        install(host,auth,replace_peer_key(previous,'/usr/local/bin/owndock-pair stream',user),'644')
        for unit in BASE.glob('owndock-pair*.*'):
            if unit.suffix in ['.service','.socket'] and 'backup' not in unit.name and 'stage' not in unit.name:
                install(host,'/etc/systemd/system/'+unit.name,unit.read_bytes(),'644')
        install(host,'/usr/local/bin/od-reclaim',(BASE/'od-reclaim').read_bytes(),'755')
        install(host,'/usr/local/bin/od-link-gc',(BASE/'od-link-gc').read_bytes(),'755')
        for unit in ('od-reclaim.service','od-reclaim.timer','od-link-gc.service','od-link-gc.timer'):
            install(host,'/etc/systemd/system/'+unit,(BASE/unit).read_bytes(),'644')
        print(host,remote(host,'systemctl daemon-reload && systemctl enable --now od-link-gc.timer od-reclaim.timer owndock-pair-master.service && systemctl enable owndock-pair && systemctl restart owndock-pair && systemctl is-active owndock-pair'),flush=True)

if __name__=='__main__':main(*sys.argv[1:])
