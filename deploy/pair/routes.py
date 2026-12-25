"""Install a dedicated loopback route with one SSH key per exported port."""
from install import install,remote,replace_peer_key
from pathlib import Path
import sys,json,re

# Dedicated low-concurrency links only. The shared dynamic ingress can
# exceed sshd MaxSessions and must keep separate transports.
POOLED_EXPORTS = (3100,9090,19610,20990)

def link_options(export):
    if not isinstance(export,int) or not 1 <= export <= 65535:
        raise ValueError('invalid port')
    if export not in POOLED_EXPORTS:
        return '\n'
    return f'''
 ControlMaster no
 ControlPath /run/od-link-{export}.sock
'''

def link(src,dst,local,export):
    if not all(re.fullmatch('[a-zA-Z0-9.-]+',x) for x in (src,dst)) or src==dst:raise ValueError('invalid peers')
    key=f'/etc/owndock-pair/link-{export}'
    pub=remote(src,f"""set -e
test -s {key} || ssh-keygen -q -t ed25519 -N '' -f {key}
cut -d' ' -f1,2 {key}.pub""")
    auth='/var/lib/owndock-peer/.ssh/authorized_keys'
    previous=remote(dst,'cat '+auth)
    data=replace_peer_key(previous,f'/usr/local/bin/od-route relay {export}',pub)
    install(dst,auth,data,'644')
    conf=remote(src,"sed 's|IdentityFile /etc/owndock-pair/peer|IdentityFile "+key+"|' /etc/owndock-pair/ssh")
    # Never reuse another port's forced command or key.
    install(src,key+'.conf',(conf+link_options(export)).encode())
    if export in POOLED_EXPORTS:
        master='od-link-master@.service'
        install(src,'/etc/systemd/system/'+master,Path(__file__).with_name(master).read_bytes(),'644')
        remote(src,f'systemctl daemon-reload && systemctl enable --now od-link-master@{export}.service')
    unit=f'od-link-{local}'
    base='/etc/systemd/system/'+unit
    install(src,base+'.socket',f"""[Socket]
ListenStream=127.0.0.1:{local}
Accept=yes
MaxConnections=48
[Install]
WantedBy=sockets.target
""".encode(),'644')
    install(src,base+'@.service',f"""[Service]
ExecStart=/usr/bin/ssh -T -F {key}.conf peer
StandardInput=socket
StandardOutput=socket
StandardError=journal
NoNewPrivileges=yes
ProtectSystem=full
""".encode(),'644')
    remote(src,'systemctl daemon-reload && systemctl enable --now '+unit+'.socket')

def setup(binary,path):
    cfg=json.loads(Path(path).read_text())
    nodes=cfg.pop('Nodes')
    port=int(cfg['Listen'])
    if len(nodes)!=2 or not 20000<=port<=23997:raise ValueError('invalid pair')
    cfg.update(Export=port+1,Peer=port+2)
    for host,target in nodes.items():
        if not re.fullmatch('[a-zA-Z0-9.-]+',host):raise ValueError('invalid alias')
        install(host,'/usr/local/bin/od-route',Path(binary).read_bytes(),'755')
        install(host,f'/etc/owndock-pair/{port}.json',json.dumps(dict(cfg,Target=target)).encode())
    for src,dst in [tuple(nodes),tuple(reversed(nodes))]:
        link(src,dst,port+2,port+1)
        unit=f'od-route-{port}.service'
        install(src,'/etc/systemd/system/'+unit,f"""[Unit]
After=docker.service od-link-{port+2}.socket
Requires=docker.service
[Service]
ExecStart=/usr/local/bin/od-route route /etc/owndock-pair/{port}.json
Restart=always
RestartSec=5
Environment=GOMEMLIMIT=40MiB GOMAXPROCS=2
MemoryLimit=80M
NoNewPrivileges=yes
ProtectSystem=full
UMask=0077
[Install]
WantedBy=multi-user.target
""".encode(),'644')
        print(src,remote(src,'systemctl daemon-reload && systemctl enable --now '+unit+' && systemctl is-active '+unit))

if __name__=='__main__': setup(*sys.argv[1:])
