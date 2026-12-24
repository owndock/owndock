"""Pull missing encrypted Restic objects from a fixed, enrolled peer only."""
import ctypes
import datetime,grp,time,fcntl,hashlib,json,os,re,subprocess,sys,tempfile
from pathlib import Path

peer=['ssh','-i','/etc/owndock-pair/export','-F','/etc/owndock-pair/ssh','-T','peer']
allowed=re.compile(r'config|(?:keys|snapshots|index)/[a-f0-9]{64}|data/[a-f0-9]{2}/[a-f0-9]{64}')
def main():
    os.umask(0o077)
    os.chdir('/var/lib/owndock-pair')
    lock=open('mirror-pull.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    with tempfile.TemporaryDirectory(dir='.') as staging:
        sync(Path(staging))

def sync(repo):
    live=Path('mirror-copy')
    live.mkdir(exist_ok=True)
    for folder in ('data','snapshots','index','keys','locks'):
        (repo/folder).mkdir(exist_ok=True)
    lines=subprocess.check_output(peer+['mirror-list'],timeout=25).decode().splitlines()
    snapshot,mode=lines[0].split()
    if not re.fullmatch('[0-9a-f]{64}',snapshot) or mode not in ('online','fenced') or lines[-1]!='snapshots/'+snapshot:
        raise ValueError('invalid snapshot')
    received=0
    for name in lines[1:]:
        if not allowed.fullmatch(name):
            raise ValueError('bad object')
        dest=repo/name
        if dest.exists():
            continue
        dest.parent.mkdir(exist_ok=True)
        if (live/name).is_file():
            os.link(str(live/name),str(dest))
            continue
        tmp=Path('mirror.download')
        with tmp.open('wb') as out:
            subprocess.run(peer+['mirror-object '+name],stdout=out,check=True,timeout=600)
        if name!='config':
            h=hashlib.sha256()
            with tmp.open('rb') as src:
                for block in iter(lambda:src.read(1048576),b''):
                    h.update(block)
            if h.hexdigest()!=dest.name:
                raise ValueError('object mismatch')
        received+=tmp.stat().st_size
        tmp.replace(dest)
    os.environ.update(RESTIC_REPOSITORY=str(repo.resolve()),RESTIC_PASSWORD_FILE='/etc/owndock-pair/mirror.key',GOMAXPROCS='1',GOMEMLIMIT='80MiB')
    cmd=['/usr/local/bin/owndock-restic','--no-cache']
    meta=json.loads(subprocess.check_output(cmd+['snapshots','--json',snapshot]).decode())
    if len(meta)!=1 or meta[0]['id']!=snapshot or meta[0]['tags']!=[mode]:
        raise ValueError('snapshot mismatch')
    if len(sys.argv)>1:
        if sys.argv[1:]!=['verify',snapshot]:
            raise ValueError('pin required')
        with tempfile.TemporaryDirectory(dir='.') as work:
            subprocess.run(cmd+['restore',snapshot,'--verify','--target',work],check=True)
            for path in meta[0]['paths']:
                if not re.fullmatch('/var/lib/docker/volumes/[a-zA-Z0-9_.-]+/_data',path):
                    raise ValueError('invalid volume')
                print('verified',Path(path).parent.name)
    # A partial transfer or missing pinned snapshot must leave the live copy intact.
    if (live/'config').exists():
        prior=json.loads(subprocess.check_output(cmd+['snapshots','--tag','fenced','--json'],env=dict(os.environ,RESTIC_REPOSITORY=str(live.resolve()))).decode())
        if any(not (repo/'snapshots'/row['id']).exists() for row in prior):
            raise ValueError('missing fenced export')
    subprocess.run(cmd+['check'],check=True,stdout=subprocess.DEVNULL)
    exchange=ctypes.CDLL(None,use_errno=True).renameat2
    if exchange(-100,os.fsencode(str(repo)),-100,os.fsencode(str(live)),2):
        raise OSError(ctypes.get_errno(),'cannot publish mirror')
    captured=int(datetime.datetime.strptime(meta[0]['time'][:19],'%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc).timestamp())
    zone=meta[0]['time'][-6:]
    if re.fullmatch(r'[+-]\d\d:\d\d',zone):
        captured-=(1 if zone[0]=='+' else -1)*(int(zone[1:3])*3600+int(zone[4:])*60)
    status=dict(snapshot=snapshot,mode=mode,received=received,captured=captured,updated=int(time.time()))
    control=Path('/var/lib/owndock-control')
    if control.is_dir():
        tmp=control/'mirror-status.new'
        tmp.write_text(json.dumps(status))
        os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
        tmp.chmod(0o640)
        tmp.replace(control/'mirror-status.json')
    Path('mirror.next').write_text(json.dumps(status))
    Path('mirror.next').replace('mirror.json')
    print(json.dumps(status))
if __name__=='__main__':main()
