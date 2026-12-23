"""Full replica-set dump and oplog replay into a fresh, network-isolated MongoDB."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import time
import uuid


def docker(*args, **kw):
    return subprocess.run(['docker',*args],check=True,timeout=900,**kw)


def js(node, expression):
    return docker('exec',node,'mongosh','--quiet','--eval',expression,stdout=subprocess.PIPE,text=True).stdout.strip()


def checksum(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024**2),b''):
            h.update(block)
    return h.hexdigest()


def capture(source,path):
    if js(source,'print(!!db.hello().setName && db.hello().isWritablePrimary)')!='true':
        raise ValueError('writable replica set primary required')
    tmp=path.with_suffix('.partial')
    with tmp.open('xb') as f:
        docker('exec',source,'mongodump','--oplog','--gzip','--archive','--quiet',stdout=f)
        f.flush()
        os.fsync(f.fileno())
    digest=checksum(tmp)
    os.link(tmp,path)
    tmp.unlink()
    return digest


def recover(image,path,digest):
    if checksum(path)!=digest:
        raise ValueError('archive checksum mismatch')
    node='od-restore-'+uuid.uuid4().hex[:16]
    docker('run','--pull=never','--network=none','--name',node,'--memory=768m','-d',image,
           'mongod','--bind_ip','127.0.0.1','--wiredTigerCacheSizeGB','0.25',stdout=subprocess.DEVNULL)
    try:
        for _ in range(30):
            try:
                if js(node,'print(db.runCommand({ping:1}).ok)')=='1':
                    break
            except subprocess.CalledProcessError:
                time.sleep(1)
        else:
            raise RuntimeError('restore sandbox unavailable')
        with path.open('rb') as f:
            docker('exec','-i',node,'mongorestore','--archive','--gzip','--oplogReplay',
                   '--stopOnError','--quiet',stdin=f)
        js(node,'''for(const {name} of db.adminCommand({listDatabases:1}).databases){
          if(['admin','local','config'].includes(name))continue;
          const d=db.getSiblingDB(name);
          for(const c of d.getCollectionInfos({type:'collection'})){
            const r=d.runCommand({validate:c.name,full:true});
            if(!r.ok||!r.valid)throw Error('validation failed');
          }
        }''')
        return node
    except BaseException:
        docker('rm','-fv',node)
        raise


if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['capture','recover'])
    p.add_argument('source_or_image')
    p.add_argument('archive',type=pathlib.Path)
    p.add_argument('--sha256')
    a=p.parse_args()
    if a.action=='capture':
        print(capture(a.source_or_image,a.archive))
    else:
        print(recover(a.source_or_image,a.archive,a.sha256))


def consistent_database(source, database, folder):
    """Replay the full oplog locally, then export just the approved database."""
    import tempfile
    import re
    if not re.fullmatch('[a-zA-Z0-9_]+',database):
        raise ValueError('invalid database')
    image=docker('inspect','--format','{{.Image}}',source,stdout=subprocess.PIPE,text=True).stdout.strip()
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        full=pathlib.Path(tmp)/'local-only.archive'
        digest=capture(source,full)
        node=recover(image,full,digest)
        try:
            if js(node,'print(db.getSiblingDB("'+database+'").getCollectionNames().length)')=='0':
                raise ValueError('missing database')
            with (folder/'demo.archive.gz').open('xb') as stream:
                docker('exec',node,'mongodump','--quiet','--db',database,'--archive','--gzip',stdout=stream)
        finally:
            docker('rm','-fv',node,stdout=subprocess.DEVNULL)
