"""Update maintenance workers atomically, leaving the API and application processes live."""
from install import remote,BASE
import io,tarfile,re,sys
def install_guard(host):
    if not re.fullmatch('[a-zA-Z0-9.-]+',host):raise ValueError('invalid host')
    files='protect_control.py od-protect-control.service od-protect-control.timer guard.py resilience.py dispatch.py drills.py native_db.py pitr.py db_plan.py recovery.py cloud_jobs.py cloud_ops.py od-cloud-ops.service od-cloud-ops.timer cloud_events.py od-cloud-jobs.service od-recovery.service'.split()
    buf=io.BytesIO()
    with tarfile.open(mode='w',fileobj=buf) as t:
        for name in files:t.add(BASE/name,arcname=name)
    return remote(host,"""set -eu
cd /opt/owndock-control
umask 077
stage=$(mktemp -d .protected.XXXXXXXX)
tar --no-same-owner -xf - -C "$stage"
python3 -m py_compile "$stage"/*.py
test ! -e /var/lib/owndock-control/ops/request.json
for u in od-cloud-jobs od-control-backup od-recovery;do
 if systemctl is-active --quiet "$u";then exit 2;fi
done
mkdir "$stage/old"
sed 's/cloud_jobs.py$/cloud_jobs.py timer/' "$stage/od-cloud-jobs.service" >"$stage/od-control-backup.service"
for f in protect_control.py od-protect-control.timer od-protect-control.service guard.py resilience.py dispatch.py drills.py native_db.py pitr.py db_plan.py recovery.py cloud_jobs.py cloud_ops.py od-cloud-ops.service od-cloud-ops.timer cloud_events.py od-cloud-jobs.service od-recovery.service od-control-backup.service;do
 case "$f" in *.py) dest="$f";; *) dest=/etc/systemd/system/"$f";;esac
 if test -f "$dest";then cp -p "$dest" "$stage/old/$f";fi
 chown root:root "$stage/$f"
 chmod 644 "$stage/$f"
 mv -f "$stage/$f" "$dest"
done
systemctl daemon-reload
systemctl enable --now od-protect-control.timer
systemctl start od-protect-control.service
systemctl disable --now od-cloud-ops.service && systemctl enable --now od-cloud-ops.timer
systemctl start od-recovery
systemctl is-active od-cloud-ops.timer od-recovery.timer od-cloud-jobs.timer
echo "$stage"
""",buf.getvalue())
if __name__=='__main__':print(install_guard(sys.argv[1]))
