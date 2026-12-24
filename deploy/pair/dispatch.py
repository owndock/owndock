"""Choose once, before replay. An uncertain remote outcome must never trigger a second restore."""
import json,time
from pathlib import Path
import guard,native_db

def eligible(cfg,report,org,engine,now):
    if org!=cfg['org'] or org!=report['organization_id'] or cfg['peer']==cfg['control']:return False
    sample=report['hosts'][cfg['peer']]
    if sample.get('online') is not True or not 0<=now-sample['updated']<=30:return False
    guard.check(sample['memory_bytes'],sample['disk_bytes'],288 if engine=='postgres' else 576)
    return True

def choose(org,engine):
    try:
        cfg=json.loads(Path('/etc/owndock-pair/capacity.json').read_text())
        # A just-removed sandbox can still be counted in the last sample.
        for attempt in range(2):
            report=json.loads(Path('cloud-capacity.json').read_text())
            try:
                if eligible(cfg,report,org,engine,int(time.time())):return 'peer'
                break
            except guard.Denied as exc:
                if attempt or str(exc)!='low_memory':break
                time.sleep(12)
    except (OSError,ValueError,KeyError,TypeError):pass
    return 'control'

def remote(engine,db,image,path):
    size=path.stat().st_size
    if not 0<size<=2**30:raise guard.Denied('size')
    header=dict(engine=engine,database=db,image=image,size=size,digest=native_db.digest(path))
    # Follow the header with the verified bytes via a single file descriptor, without buffering the dump.
    import tempfile,shutil
    with tempfile.TemporaryFile(dir='.') as stream:
        guard.check(guard.available(),shutil.disk_usage('.').free-size,64)
        stream.write(json.dumps(header).encode()+b'\n')
        with path.open('rb') as src:shutil.copyfileobj(src,stream,262144)
        stream.seek(0)
        response=json.loads(native_db.run(native_db.PEER+['recovery'],stdin=stream,timeout=2000))
    if response.get('error') in ('low_disk','low_memory','busy','image'):
        raise guard.Denied(response['error'])
    if type(response.get('records'))!=int or response['records']<1:raise ValueError('unverified')
    return response['records']

def instance(op,key,root=None,target=None,expires=None):
    import tempfile,tarfile,shutil,os,re,datetime
    header=dict(op=op,id=key)
    if op=='renew':header.update(previous=target,expires=expires)
    with tempfile.TemporaryFile(dir='.') as wire:
        if op=='create':
            info=json.loads((root/'window.json').read_text())
            if not info['start']<=target<=info['end']:raise ValueError('time')
            files={str(p.relative_to(root)):p for p in root.rglob('*') if p.is_file() and p!=root/'window.json'}
            if set(files)!=set(info['files']) or any(p.is_symlink() or native_db.digest(p)!=info['files'][k] for k,p in files.items()):
                raise ValueError('window')
            size=sum(p.stat().st_size for p in files.values())
            if size>=2**30:raise guard.Denied('size')
            guard.check(guard.available(),shutil.disk_usage('.').free-2*size,64)
            with tempfile.TemporaryFile(dir='.') as bundle:
                with tarfile.open(fileobj=bundle,mode='w',format=tarfile.USTAR_FORMAT) as tar:
                    if info['engine']=='mysql':
                        logs=info['logs']
                        if (not logs or set(files)!={'base.sql',*logs} or len(set(logs))!=len(logs) or
                            any(not re.fullmatch('[A-Za-z0-9_-]+[.][0-9]+',n) for n in logs) or
                            not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,62}',info['database']) or
                            type(info['position'])!=int or info['position']<4):raise ValueError('binlog')
                        tar.add(str(files['base.sql']),arcname='base.sql',recursive=False)
                        iso=datetime.datetime.utcfromtimestamp(target).strftime('%Y-%m-%d %H:%M:%S')
                        with tempfile.TemporaryFile(dir='.') as sql:
                            native_db.run([os.getenv('MYSQLBINLOG','/usr/local/bin/mysqlbinlog'),
                                '--start-position='+str(info['position']),'--stop-datetime='+iso,
                                '--database='+info['database']]+[str(files[n].resolve()) for n in logs],
                                stdout=sql,env=dict(os.environ,TZ='UTC'))
                            entry=tarfile.TarInfo('changes.sql')
                            entry.size=sql.tell()
                            if entry.size+files['base.sql'].stat().st_size>2**30:raise guard.Denied('size')
                            sql.seek(0)
                            tar.addfile(entry,sql)
                    else:
                        for name,path in files.items():tar.add(str(path),arcname=name,recursive=False)
                import hashlib
                header.update(engine=info['engine'],image=info['image'],database=info['database'],size=bundle.tell(),
                              target=target,expires=expires)
                bundle.seek(0)
                h=hashlib.sha256()
                for chunk in iter(lambda:bundle.read(131072),b''):h.update(chunk)
                header['digest']=h.hexdigest()
                wire.write(json.dumps(header).encode()+b'\n')
                bundle.seek(0)
                shutil.copyfileobj(bundle,wire,131072)
        else:wire.write(json.dumps(header).encode()+b'\n')
        wire.seek(0)
        result=json.loads(native_db.run(['ssh','-C','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=4']+native_db.PEER[1:]+['recovery'],stdin=wire,timeout=20 if op=='inspect' else 2000))
    if result.get('error') in ('low_memory','low_disk','busy','image'):raise guard.Denied(result['error'])
    state=result.get('state')
    if op=='deadline' and state in ('running','exited') and type(result.get('expires'))==int:
        return state,result['expires']
    if state not in ('running','exited','missing'):raise ValueError('remote '+str(result.get('error')))
    return state
