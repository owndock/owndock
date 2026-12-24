import concurrent.futures,re,secrets,sys
from pathlib import Path
from install import install,remote
from routes import link
def setup(binary,org,left,right):
    if left==right or not re.fullmatch('[a-f0-9]{32}',org) or not all(re.fullmatch('[a-zA-Z0-9.-]+',x) for x in (left,right)):raise ValueError('invalid pair')
    key=secrets.token_hex(32).encode()
    def node(host,peer):
        install(host,'/usr/local/bin/od-fleet',Path(binary).read_bytes(),'755')
        install(host,'/etc/owndock-pair/fleet.key',key)
        for port in range(20800,20810,3):
            link(host,peer,port+2,port+1)
        link(host,peer,20993,20992)
        if host==left:link(host,peer,20991,20990)
        directory='/var/lib/owndock-control/ops' if host==left else '/var/lib/owndock-pair/'
        install(host,'/etc/systemd/system/od-fleet.service',f"""[Unit]
After=docker.service
Requires=docker.service
[Service]
ExecStart=/usr/local/bin/od-fleet fleet {org} {directory}
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
Environment=GOMEMLIMIT=40MiB GOMAXPROCS=2
MemoryLimit=96M
UMask=0077
[Install]
WantedBy=multi-user.target
""".encode(),'644')
        print(host,remote(host,'systemctl daemon-reload && systemctl enable --now od-fleet && systemctl is-active od-fleet'))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results=[pool.submit(node,*args) for args in [(left,right),(right,left)]]
        for result in results:result.result()
if __name__=='__main__':setup(*sys.argv[1:])
