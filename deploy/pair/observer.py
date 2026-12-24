from routes import link
from install import install,remote
import pathlib,sys,re
def setup(folder,org,control,monitor):
    if not re.fullmatch('[a-f0-9]{32}',org):raise ValueError('invalid organization')
    install(control,'/usr/local/bin/od-route',(folder/'route').read_bytes(),'755')
    link(monitor,control,19611,19610)
    for node,port in [(control,13100),(monitor,3100)]:
        install(node,'/usr/local/bin/od-observer',(folder/'observer').read_bytes(),'755')
        install(node,'/etc/systemd/system/od-observer.service',f"""[Unit]
After=docker.service
[Service]
Environment=ORGANIZATION={org} LOKI=http://127.0.0.1:{port} GOMEMLIMIT=30MiB
ExecStart=/usr/local/bin/od-observer
Restart=always
RestartSec=5
ProtectHome=yes
ProtectSystem=full
NoNewPrivileges=yes
MemoryLimit=64M
[Install]
WantedBy=multi-user.target
""".encode(),'644')
        print(node,remote(node,'systemctl daemon-reload && systemctl enable --now od-observer && systemctl is-active od-observer'))
if __name__=='__main__':setup(pathlib.Path(sys.argv[1]),*sys.argv[2:])
