"""One baseline per day, immutable native log segments and encrypted peer receipts."""
import json,os,shutil,tempfile,time,re
from pathlib import Path
import native_db as db
import pitr

def append(folder,old):
    part=old.get('parts',0)+1
    cursor=dict(old)
    for key in ('wal','file','anchor'):
        if 'next_'+key in cursor:cursor[key]=cursor['next_'+key]
    dest=folder/('%04d'%part)
    with tempfile.TemporaryDirectory(dir=str(folder)) as tmp:
        path=Path(tmp)
        pitr.finish(cursor,path,True)
        if cursor['end']<=old.get('end',old['start']):raise ValueError('clock regression')
        if dest.exists():shutil.rmtree(str(dest))
        path.rename(dest)
    out=dict(old,parts=part,end=cursor['end'])
    for key in ('next_wal','next_anchor','next_file'):
        if key in cursor:out[key]=cursor[key]
    return out

def link(src,dest,sha):
    if src.is_symlink() or db.digest(src)!=sha:raise ValueError('broken chain')
    dest.parent.mkdir(exist_ok=True)
    os.link(str(src),str(dest))

def assemble(folder,count,tmp):
    info=json.loads((folder/'baseline').read_text())
    for name,sha in info['files'].items():link(folder/name,tmp/name,sha)
    info['logs']=[]
    for i in range(1,count+1):
        path=folder/('%04d'%i)
        part=json.loads((path/'window.json').read_text())
        if any(part[k]!=info[k] for k in ('base','source','engine','start','database')) or part.get('parts',0)!=i-1:
            raise ValueError('wrong segment')
        for key in ('wal','file','anchor'):
            if key in info and part[key]!=info.get('next_'+key,info[key]):raise ValueError('cursor gap')
            if 'next_'+key in part:info['next_'+key]=part['next_'+key]
        for name,sha in part['files'].items():
            if name=='changes.bson':
                if db.digest(path/name)!=sha:raise ValueError('broken oplog')
                with (path/name).open('rb') as src,(tmp/name).open('ab') as dst:shutil.copyfileobj(src,dst)
            else:link(path/name,tmp/name,sha)
        info['logs'].extend(part.get('logs',[]))
        info['end']=part['end']
    info['files']={str(p.relative_to(tmp)):db.digest(p) for p in tmp.rglob('*') if p.is_file()}
    (tmp/'window.json').write_text(json.dumps(info))

def restic(stage,*args):
    env=dict(os.environ,RESTIC_PASSWORD_FILE=db.KEY,RESTIC_REPOSITORY=str(stage/'repo'),
             GOMAXPROCS='1',GOMEMLIMIT='80MiB')
    db.run([db.RESTIC,'--no-cache']+list(args),cwd=str(stage),env=env)

def upload(folder,row,part,previous):
    with tempfile.TemporaryDirectory(dir=str(folder)) as work:
        stage=Path(work).resolve()
        payload=stage/'payload'
        payload.mkdir()
        if part:
            src=folder/('%04d'%part)
            files=list(src.rglob('*'))
        else:
            src=folder
            files=[src/'baseline']+list(src.glob('base.*'))
        for f in files:
            if not f.is_file():continue
            dest=payload/f.relative_to(src)
            dest.parent.mkdir(exist_ok=True)
            os.link(str(f),str(dest))
        (stage/'receipt').write_text(json.dumps(dict(id=row['id'],source=row['source'],part=part,previous=previous)))
        restic(stage,'init')
        restic(stage,'backup','--quiet','payload','receipt')
        restic(stage,'check','--read-data')
        db.run(['tar','-cf','package','repo'],cwd=str(stage))
        pin=db.digest(stage/'package')
        days=min(90,max(1,(row['expires']-row['end']+86399)//86400+1))
        with (stage/'package').open('rb') as f:
            receipt=db.run(db.PEER+['db-store-'+str(days)],stdin=f).decode().strip()
        if receipt!=pin:raise ValueError('bad vault receipt')
        return pin

def sync(folder,row,save):
    while row.get('sent',-1)<row['parts']:
        i=row.get('sent',-1)+1
        pin=upload(folder,row,i,row.get('pin',''))
        row.update(sent=i,pin=pin)
        save()
    if row.get('published')!=row['pin']:
        receipt=db.run(db.PEER+['pitr-'+row['id']+'-'+row['pin']]).decode().strip()
        if receipt!=row['pin']:raise ValueError('unpublished chain')
        row['published']=receipt
        save()

def recover(pin,output,fetch):
    if output.exists():raise FileExistsError(output)
    with tempfile.TemporaryDirectory(dir=str(output.parent)) as work:
        root=Path(work).resolve()
        chain=root/'chain'
        chain.mkdir()
        expected=None
        while True:
            if not re.fullmatch('[0-9a-f]{64}',pin):raise ValueError('bad pin')
            with tempfile.TemporaryDirectory(dir=str(root)) as td:
                stage=Path(td)
                package=stage/'package'
                with package.open('wb') as f:fetch(pin,f)
                if db.digest(package)!=pin:raise ValueError('wrong package')
                db.run(['tar','-xf','package','repo'],cwd=td)
                restic(stage,'restore','latest','--verify','--target','check')
                meta=json.loads((stage/'check/receipt').read_text())
                if expected is None:
                    count=meta['part']
                    if not 1<=count<=1000:raise ValueError('bad part count')
                    expected=(meta['id'],meta['source'],count)
                if expected!=(meta['id'],meta['source'],meta['part']):raise ValueError('missing segment')
                i=meta['part']
                (stage/'check/payload').rename(chain/('%04d'%i) if i else root/'base')
                pin=meta['previous']
                if i==0:
                    if pin:raise ValueError('invalid baseline')
                    break
                expected=(meta['id'],meta['source'],i-1)
        for f in (root/'base').iterdir():f.rename(chain/f.name)
        if json.loads((chain/'baseline').read_text())['base']!=expected[0]:raise ValueError('wrong base')
        ready=root/'ready'
        ready.mkdir()
        assemble(chain,count,ready)
        ready.rename(output)

if __name__=='__main__':
    import argparse
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('pin')
    parser.add_argument('output',type=Path)
    parser.add_argument('--vault',type=Path)
    parser.add_argument('--key',default=db.KEY)
    parser.add_argument('--restic',default=db.RESTIC)
    args=parser.parse_args()
    db.KEY=str(Path(args.key).resolve())
    db.RESTIC=args.restic
    def fetch(pin,f):
        if args.vault:
            with (args.vault/(pin+'.tar')).open('rb') as src:shutil.copyfileobj(src,f)
        else:db.run(db.PEER+['db-fetch-'+pin],stdout=f)
    recover(args.pin,args.output,fetch)
