"""Read the frozen legacy repository without any workstation access."""
import gzip,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path

def verify(snapshot):
    if not re.fullmatch('[0-9a-f]{64}',snapshot):
        raise ValueError('invalid snapshot')
    env=dict(os.environ,RESTIC_PASSWORD_FILE='/etc/owndock-pair/legacy.key',RESTIC_REPOSITORY='/var/lib/owndock-legacy/repository')
    command=['/usr/local/bin/owndock-restic','--no-cache']
    rows=json.loads(subprocess.check_output(command+['snapshots','--json',snapshot],env=env,timeout=60).decode())
    if len(rows)!=1 or rows[0]['id']!=snapshot or 'owndock-demo-auto' not in rows[0]['tags']:
        raise ValueError('not a managed backup')
    path=rows[0]['paths'][0]
    if path not in ('/bundle.tar','/demo.archive.gz'):
        raise ValueError('unsupported format')
    with tempfile.TemporaryFile() as archive,tempfile.TemporaryFile() as bundle:
        dest=bundle if path=='/bundle.tar' else archive
        subprocess.run(command+['dump',snapshot,path],stdout=dest,check=True,env=env,timeout=900)
        size=dest.tell()
        dest.seek(0)
        if dest is bundle:
            spec=importlib.util.spec_from_file_location('legacy',Path(__file__).with_name('ops-worker.py'))
            worker=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(worker)
            worker.verify_bundle(bundle,archive)
        with gzip.GzipFile(fileobj=archive) as content:
            if not content.read(1):
                raise ValueError('empty archive')
            while content.read(1048576):
                pass
        return size
