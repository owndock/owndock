from install import BASE, remote, install
import sys,re

def setup(src,dst):
    if src==dst or not all(re.fullmatch('[a-zA-Z0-9.-]+',n) for n in (src,dst)):
        raise ValueError('bad aliases')
    remote(src,'cd /var/lib/owndock-control && test ! -e ops/request.json && ! systemctl is-active --quiet od-control-backup.service')
    install(dst,'/usr/local/bin/od-db-expire',(BASE/'db-expire').read_bytes(),'755')
    for name in ('od-db-expire.timer','od-db-expire.service'):
        install(dst,'/etc/systemd/system/'+name,(BASE/name).read_bytes(),'644')
    remote(dst,'systemctl daemon-reload && systemctl enable --now od-db-expire.timer')
    if remote(dst,'test -f /etc/owndock-pair/restore-images.json && echo enabled || true'):
        py=remote(dst,'command -v python3 || command -v python')
        if py not in ('/usr/bin/python','/usr/bin/python3'):raise ValueError('interpreter')
        install(dst,'/usr/local/bin/od-control-store',(BASE/'control-store').read_text().replace('/usr/bin/python ',py+' ').encode(),'755')
    else:
        install(dst,'/usr/local/bin/od-control-store',(BASE/'control-store').read_bytes(),'755')
    install(src,'/usr/local/bin/od-dump-control',(BASE/'dump-control').read_bytes(),'700')
    install(src,'/usr/local/bin/od-control-backup',(BASE/'control-backup').read_bytes(),'700')
    for name in ('roll-api.sh','api-probe.py','monitored-switch.sh','prepare-api-bridge.sh'):
        install(src,'/opt/owndock-control/'+name,(BASE/name).read_bytes(),'700')
    install(src,'/etc/systemd/system/od-api-bridge.service',(BASE/'od-api-bridge.service').read_bytes(),'644')
    for name in ('guard.py','dispatch.py','drills.py','segments.py','recovery.py','pitr.py','independent-dr.py','db_plan.py','native_db.py','recover-native.py','online.py','resilience.py','cloud_jobs.py','cloud_ops.py','legacy_restore.py','import_history.py'):
        install(src,'/opt/owndock-control/'+name,(BASE/name).read_bytes(),'644')
    for name in ('od-cloud-ops.service','od-cloud-ops.timer','od-recovery.service','od-recovery.timer','od-cloud-jobs.service','od-cloud-jobs.timer'):
        install(src,'/etc/systemd/system/'+name,(BASE/name).read_bytes(),'644')
    service=(BASE/'od-control-backup.service').read_text()
    install(src,'/etc/systemd/system/od-control-backup.service',service.encode(),'644')
    remote(src,'systemctl daemon-reload && systemctl disable --now od-cloud-ops.service && systemctl enable --now od-cloud-ops.timer && systemctl enable --now od-cloud-jobs.timer od-recovery.timer')

if __name__=='__main__':setup(*sys.argv[1:])
