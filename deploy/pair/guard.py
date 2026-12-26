"""Serialize expensive maintenance and leave headroom for the live control plane."""
import contextlib,fcntl,os,shutil,time,subprocess
from pathlib import Path

MIB=1024**2
RESERVE=384
DISK=2*1024**3
BUDGET={'remote_restore':192,'backup':224,'restore':192,'db_backup':192,'archive':192,
        'db_start':896,'db_restore':896,'db_replay':896}

def compact_backup():
    """Allow reduced admission only inside a verified, capped backup unit."""
    if os.getenv('OWNDOCK_COMPACT_BACKUP')!='1':return False
    unit='/system.slice/od-control-backup.service'
    try:
        for line in Path('/proc/self/cgroup').read_text().splitlines():
            _,controllers,path=line.split(':',2)
            if path!=unit:continue
            if 'memory' in controllers.split(','):
                limit=Path('/sys/fs/cgroup/memory'+unit+'/memory.limit_in_bytes')
            elif not controllers:
                limit=Path('/sys/fs/cgroup'+unit+'/memory.max')
            else:continue
            if 0<int(limit.read_text())<=128*MIB:return True
    except (ValueError,OSError):pass
    return False

def package_window():
    """Avoid the full backup timeout window before a competing cache refresh."""
    if not Path('/usr/lib/systemd/system/dnf-makecache.timer').exists():return False
    try:
        state=subprocess.check_output(['systemctl','show','-p','ActiveState','--value',
                                       'dnf-makecache.service','dnf-makecache.timer'],timeout=4).split()
        if len(state)!=2:return True
        if state[0] not in (b'inactive',b'failed'):return True
        if state[1]!=b'active':return False
        timer=['busctl','get-property','org.freedesktop.systemd1',
               '/org/freedesktop/systemd1/unit/dnf_2dmakecache_2etimer',
               'org.freedesktop.systemd1.Timer']
        for prop,clock in [('NextElapseUSecMonotonic',time.monotonic),('NextElapseUSecRealtime',time.time)]:
            _,raw=subprocess.check_output(timer+[prop],timeout=4).split()
            when=int(raw)
            if 0<when<=(clock()+75*60)*1000000:return True
        return False
    except (ValueError,OSError,subprocess.SubprocessError):return True

class Denied(Exception):pass

def check(memory,disk,budget):
    if memory < (RESERVE+budget)*MIB:raise Denied('low_memory')
    if disk < DISK:raise Denied('low_disk')

def maintenance_capacity():
    # A short-lived drop between the last scheduler sample and admission
    # must not be hidden by a subsequent bounce in MemAvailable.
    live=available()
    try:
        import json
        cached=json.loads(Path('capacity-sample.json').read_text())
        cfg=json.loads(Path('/etc/owndock-pair/capacity.json').read_text())
        prior=cached['hosts'][cfg['control']]
        if 0<=time.time()-prior['updated']<=16 and prior['online'] is True:
            return min(live,int(prior['memory_bytes']))
    except (ValueError,TypeError,KeyError,OSError):
        pass
    return live

def available():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):return int(line.split()[1])*1024
    raise Denied('no_sample')

@contextlib.contextmanager
def admission(action,engine=None):
    # Wait only before starting work. A transport error after submission must never trigger replay.
    from contextlib import ExitStack
    with ExitStack() as stack:
        for attempt in range(5):
            try:
                stack.enter_context(admit(action,engine))
                break
            except Denied as exc:
                if action!='remote_restore' or str(exc) not in ('low_memory','busy') or attempt==4:raise
                time.sleep(12)
        yield

@contextlib.contextmanager
def admit(action,engine=None):
    if action in ('api_upgrade','db_delete','db_stop','db_plan','db_renew'):
        yield
        return
    budget=BUDGET[action]
    if action=='backup' and package_window():raise Denied('busy')
    # mongodump runs in the database cgroup. Reserve extra space for it.
    if action=='backup' and compact_backup():budget=128+64
    if engine=='postgres' and action in ('db_restore','db_replay','db_start'):budget=288
    try:
        lock=open('maintenance.lock','a')
    except OSError:raise Denied('no_sample')
    with lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Denied('busy')
        try:
            free=min(shutil.disk_usage(str(path)).free for path in (Path('.'),Path('/var/lib/docker')) if path.exists())
            check(maintenance_capacity(),free,budget)
        except (OSError,IndexError,ValueError):raise Denied('no_sample')
        yield
