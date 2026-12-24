from install import install,remote,replace_peer_key,BASE
import sys,re
def setup(src,dst):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',n) for n in (src,dst)):raise ValueError('bad aliases')
    key='/etc/owndock-pair/control-backup'
    pub=remote(src,f"""set -e;umask 077
test -s /etc/owndock-pair/control-recovery.key || openssl rand -hex 32 >/etc/owndock-pair/control-recovery.key
test -s {key} || ssh-keygen -q -t ed25519 -N '' -f {key}
cut -d' ' -f1,2 {key}.pub""")
    auth='/var/lib/owndock-peer/.ssh/authorized_keys'
    remote(dst,'install -d -m700 -o od-peer /var/lib/owndock-vault')
    install(dst,'/usr/local/bin/od-control-store',(BASE/'control-store').read_bytes(),'755')
    install(dst,auth,replace_peer_key(remote(dst,'cat '+auth),'/usr/local/bin/od-control-store',pub),'644')
    install(src,key+'.conf',(remote(src,"sed 's|IdentityFile /etc/owndock-pair/peer|IdentityFile "+key+"|' /etc/owndock-pair/ssh")+'\n').encode())
    install(src,'/usr/local/bin/od-dump-control',(BASE/'dump-control').read_bytes(),'700')
    install(src,'/usr/local/bin/od-control-backup',(BASE/'control-backup').read_bytes(),'700')
    install(src,'/etc/systemd/system/od-control-backup.service',b'''[Unit]
After=docker.service
[Service]
Type=oneshot
Environment=GOMEMLIMIT=100MiB GOMAXPROCS=1
Nice=15
IOSchedulingClass=idle
ExecStart=/usr/local/bin/od-control-backup
ExecStart=/usr/local/bin/od-control-backup verify
TimeoutStartSec=30min
''','644')
    install(src,'/etc/systemd/system/od-control-backup.timer',b'''[Timer]
OnCalendar=*-*-* 04:35:00
Persistent=true
[Install]
WantedBy=timers.target
''','644')
    print(remote(src,'systemctl daemon-reload && systemctl enable --now od-control-backup.timer && systemctl start --no-block od-control-backup.service'))
if __name__=='__main__':setup(*sys.argv[1:])
