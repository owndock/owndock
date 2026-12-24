"""Read an encrypted package directly from an independent vault. No API or control host."""
import argparse, os, re, tempfile, subprocess
from pathlib import Path
import native_db as db

def recover(host,pin,key,binary,image,stamp=None,output=None):
    if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9.-]*',host) or not re.fullmatch('[a-f0-9]{64}',pin):
        raise ValueError('bad vault or digest')
    if stamp and not re.fullmatch('[0-9]{8}T[0-9]{6}Z',stamp):
        raise ValueError('bad receipt')
    if key.stat().st_mode & 0o077 or not key.is_file():
        raise ValueError('private local key required')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        base=Path(directory).resolve()
        archive=base/'encrypted.tar'
        filename=stamp if stamp else 'databases/'+pin
        with archive.open('wb') as out:
            db.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-T','root@'+host,
                    'cat /var/lib/owndock-vault/'+filename+'.tar'],stdout=out)
        if db.digest(archive)!=pin:raise ValueError('digest mismatch')
        db.run(['tar','-xf',str(archive),'repo'],cwd=directory)
        env=dict(os.environ,RESTIC_REPOSITORY=str(base/'repo'),RESTIC_PASSWORD_FILE=str(key.resolve()))
        for args in (['check','--read-data'],['restore','latest','--verify','--target',str(base/'check')]):
            db.run([binary,'--no-cache']+args,env=env)
        data=base/'check'
        if stamp:
            path=data/'db.gz'
            engine,name='mongo','owndock_demo'
            for line in (data/'oplog.sha256').read_text().splitlines():
                sha,file=line.split('  ',1)
                if not (data/file).resolve().is_relative_to(data) or db.digest(data/file)!=sha:
                    raise ValueError("invalid control archive")
        else:
            meta=db.json.loads((data/'meta').read_text())
            engine,name=meta['engine'],meta['database']
            path=data/'dump'
            if db.digest(path)!=meta['sha256']:raise ValueError('bad database digest')
        count=db.validate(engine,name,image,path)
        if count<=0:raise ValueError('empty recovery')
        if output:
            import shutil
            if output.exists():raise FileExistsError(output)
            output.parent.mkdir(parents=True,exist_ok=True)
            with tempfile.TemporaryDirectory(dir=str(output.parent)) as stage:
                shutil.copytree(str(data),stage+'/verified')
                os.rename(stage+'/verified',str(output))
        print(engine,name,count,'verified offline from vault')

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ('host','pin','image'):parser.add_argument(field)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--stamp')
    parser.add_argument('--key',type=Path,required=True)
    parser.add_argument('--restic',default='restic')
    a=parser.parse_args()
    recover(a.host,a.pin,a.key,a.restic,a.image,a.stamp,a.output)
