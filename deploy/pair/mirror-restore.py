"""Restore a local pinned replica without contacting the original host."""
import fcntl,json,os,re,subprocess,sys,tempfile,uuid
from pathlib import Path

def restore(pin,stage=False):
    if not re.fullmatch('[0-9a-f]{64}',pin):
        raise ValueError('pin required')
    os.umask(0o077)
    os.chdir('/var/lib/owndock-pair')
    lock=open('mirror-pull.lock','a')
    fcntl.flock(lock,fcntl.LOCK_SH)
    os.environ.update(RESTIC_REPOSITORY=os.path.abspath('mirror-copy'),RESTIC_PASSWORD_FILE='/etc/owndock-pair/mirror.key',GOMAXPROCS='1',GOMEMLIMIT='80MiB')
    cmd=['/usr/local/bin/owndock-restic','--no-cache']
    rows=json.loads(subprocess.check_output(cmd+['snapshots','--json',pin]).decode())
    if len(rows)!=1 or rows[0]['id']!=pin or (stage and rows[0]['tags']!=['fenced']):
        raise ValueError('staging requires a pinned fenced snapshot')
    paths=rows[0]['paths']
    if not 1<=len(paths)<=8 or not all(re.fullmatch('/var/lib/docker/volumes/[a-zA-Z0-9_.-]+/_data',p) for p in paths):
        raise ValueError('invalid volume set')
    result={}
    with tempfile.TemporaryDirectory(dir='.') as tmp:
        subprocess.run(cmd+['restore',pin,'--verify','--target',tmp],check=True,stdout=subprocess.DEVNULL)
        if stage:
            try:
                for path in paths:
                    src=Path(tmp)/path.lstrip('/')
                    if not src.is_dir() or src.resolve()!=src.absolute():
                        raise ValueError('invalid root')
                    for item in src.rglob('*'):
                        if item.is_symlink() or (not item.is_dir() and not item.is_file()) or item.stat().st_mode & 0o6000:
                            raise ValueError('unsupported file')
                    name='od-stage-'+uuid.uuid4().hex
                    subprocess.check_call(['docker','volume','create','--label','net.owndock.pair.snapshot='+pin,name],stdout=subprocess.DEVNULL)
                    spec=json.loads(subprocess.check_output(['docker','volume','inspect',name]).decode())[0]
                    dest=spec['Mountpoint']
                    if dest!='/var/lib/docker/volumes/'+name+'/_data' or spec['Labels'].get('net.owndock.pair.snapshot')!=pin or os.listdir(dest):
                        raise ValueError('unexpected destination')
                    result[src.parent.name]=name
                    subprocess.check_call(['cp','-a','--',str(src)+'/.',dest])
                    subprocess.check_call(['diff','-qr',str(src),dest])
            except Exception:
                for name in result.values():
                    subprocess.call(['docker','volume','rm',name],stdout=subprocess.DEVNULL)
                raise
    print(json.dumps(dict(verified=pin,staged=result)))

if __name__=='__main__':
    if len(sys.argv)!=3 or sys.argv[1] not in ('verify','stage'):
        raise SystemExit('usage: verify|stage SNAPSHOT')
    restore(sys.argv[2],sys.argv[1]=='stage')
