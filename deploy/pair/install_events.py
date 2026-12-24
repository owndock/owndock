from install import BASE,install,remote
import sys,re

def setup(host,binary):
    if not re.fullmatch('[a-zA-Z0-9.-]+',host):
        raise ValueError('bad alias')
    from pathlib import Path
    install(host,'/opt/owndock-control/event-reader',Path(binary).read_bytes(),'700')
    remote(host,'cd /var/lib/owndock-control && install -d -m700 cloud-events && touch cloud-events/enable-approval-notifications')
    for path in (BASE/'cloud_ops.py',BASE/'resilience.py',BASE/'cloud_events.py',BASE.parent/'ops-worker.py',BASE.parent/'audit_archive.py'):
        install(host,'/opt/owndock-control/'+path.name,path.read_bytes(),'644')
    for name,mode,timer in [('audit','archive','OnCalendar=*-*-* 03:55:00\nPersistent=true'),('approvals','deliver','OnBootSec=30\nOnUnitInactiveSec=30\nAccuracySec=5')]:
        service=(BASE/'od-cloud-jobs.service').read_text().replace('cloud_jobs.py','cloud_events.py '+mode)
        install(host,'/etc/systemd/system/od-cloud-'+name+'.service',service.encode(),'644')
        install(host,'/etc/systemd/system/od-cloud-'+name+'.timer',('[Timer]\n'+timer+'\n[Install]\nWantedBy=timers.target\n').encode(),'644')
    remote(host,'systemctl daemon-reload && systemctl restart od-cloud-ops && systemctl enable --now od-cloud-audit.timer && systemctl start --no-block od-cloud-audit.service')
if __name__=='__main__':setup(*sys.argv[1:])
