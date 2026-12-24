"""Serialize expensive maintenance and leave headroom for the live control plane."""
import contextlib,fcntl,os,shutil,time
from pathlib import Path

MIB=1024**2
RESERVE=384
DISK=2*1024**3
BUDGET={'remote_restore':192,'backup':224,'restore':192,'db_backup':192,'archive':192,
        'db_start':896,'db_restore':896,'db_replay':896}

class Denied(Exception):pass

def check(memory,disk,budget):
    if memory < (RESERVE+budget)*MIB:raise Denied('low_memory')
    if disk < DISK:raise Denied('low_disk')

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
    if engine=='postgres' and action in ('db_restore','db_replay','db_start'):budget=288
    try:
        lock=open('maintenance.lock','a')
    except OSError:raise Denied('no_sample')
    with lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Denied('busy')
        try:
            free=min(shutil.disk_usage(str(path)).free for path in (Path('.'),Path('/var/lib/docker')) if path.exists())
            check(available(),free,budget)
        except (OSError,IndexError,ValueError):raise Denied('no_sample')
        yield
