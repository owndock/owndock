"""Single-purpose SSH receiver. Runs with the system interpreter on EL7 and newer."""
from __future__ import print_function
import binascii, fcntl, hashlib, json, os, re, signal, subprocess, sys, tempfile, time, uuid

BUDGET={'postgres':288,'mysql':576,'mongo':576}

def check_space(engine,size):
    with open('/proc/meminfo') as src:
        free=next(int(line.split()[1]) for line in src if line.startswith('MemAvailable:'))
    if free < (384+BUDGET[engine])*1024:
        raise ValueError('low_memory')
    for path in ('/var/lib/docker','/var/tmp'):
        st=os.statvfs(path)
        if st.f_frsize*st.f_bavail < 2**31+size*3:
            raise ValueError('low_disk')

def docker(*args,**kw):
    cmd=['/usr/bin/timeout',str(kw.pop('timeout',900)),'/usr/bin/docker']+list(args)
    with tempfile.TemporaryFile(dir='/var/tmp') as result:
        subprocess.check_call(cmd,stdout=result,stderr=open(os.devnull,'wb'),**kw)
        result.seek(0)
        data=result.read(1048577)
        if len(data)>1048576:raise ValueError('output')
        return data

def receive(src):
    header=src.readline(16385)
    if len(header)>16384 or not header.endswith(b'\n'):raise ValueError('header')
    meta=json.loads(header)
    if 'op' in meta:
        import sys
        sys.path.insert(0,'/usr/local/lib/owndock')
        import peer_pitr
        return peer_pitr.operate(meta,src,docker,check_space)
    engine,db,size=meta['engine'],meta['database'],meta['size']
    if engine not in BUDGET or not re.match(r'^[A-Za-z][A-Za-z0-9_]{0,62}\Z',db) or type(size)!=int or not 0<size<=2**30:
        raise ValueError('header')
    with open('/etc/owndock-pair/restore-images.json') as f:
        image=json.load(f).get(engine)
    allowed=image if isinstance(image,list) else [image]
    image=allowed[0]
    if not image or meta['image'] not in allowed or not re.match(r'^sha256:[a-f0-9]{64}\Z',image):
        raise ValueError('image')
    with open('/run/od-restore.lock','a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except IOError:raise ValueError('busy')
        check_space(engine,size)
        with tempfile.TemporaryFile(dir='/var/tmp') as tmp:
            h=hashlib.sha256()
            while size:
                piece=src.read(min(size,262144))
                if not piece:raise ValueError('truncated')
                tmp.write(piece)
                h.update(piece)
                size-=len(piece)
            if h.hexdigest()!=meta['digest']:raise ValueError('digest')
            check_space(engine,meta['size'])
            tmp.seek(0)
            signal.alarm(0)
            return validate(engine,db,image,tmp)

def main():
    os.umask(0o077)
    os.chdir('/')
    os.environ.clear()
    os.environ.update(PATH='/usr/bin:/bin',HOME='/root',LC_ALL='C')
    signal.alarm(900)
    try:
        value=receive(getattr(sys.stdin,'buffer',sys.stdin))
        print(json.dumps(value if isinstance(value,dict) else dict(records=value) if isinstance(value,int) else dict(state=value)))
    except (RuntimeError,subprocess.CalledProcessError,KeyError,TypeError,IOError):
        print(json.dumps(dict(error='failed')))
    except ValueError as e:
        code=str(e)
        print(json.dumps(dict(error=code if code in ('low_disk','low_memory','busy','image') else 'invalid')))

def validate(engine,db,image,src):
    # A new, unreachable instance for every replay. No host mounts or live credentials.
    name='od-replay-'+uuid.uuid4().hex[:16]
    extra={'mysql':['-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes'],
           'postgres':['-e','POSTGRES_HOST_AUTH_METHOD=trust'],
           'mongo':[]}[engine]
    flags={'mysql':['--performance-schema=OFF','--innodb-buffer-pool-size=32M','--skip-log-bin','--event-scheduler=OFF'],
           'postgres':[], 'mongo':['mongod','--bind_ip','127.0.0.1','--replSet','rs0','--wiredTigerEngineConfigString','cache_size=64M','--setParameter','diagnosticDataCollectionEnabled=false']}[engine]
    def call(*args,**kw):
        return docker('exec','-i',name,*args,**kw)
    cid=docker('run','--oom-score-adj=850','--pull=never','--network','none','--memory',('160m' if engine=='postgres' else '480m'),'--cpus','0.65','-e','GOMAXPROCS=1','-e','GOMEMLIMIT=48MiB','--pids-limit','256','--security-opt','no-new-privileges','-d','--name',name,*(extra+[image]+flags)).decode().strip()
    try:
        mysql=['mysql','-uroot','-BN']
        pg=['psql','-U','postgres','-At','-v','ON_ERROR_STOP=1']
        mongo=['mongosh','--quiet','--eval']
        probe={'mysql':mysql+['-h127.0.0.1','-e','SELECT 1'],
               'postgres':pg+['-h','127.0.0.1','-c','SELECT 1'],
               'mongo':mongo+['db.hello().ok']}[engine]
        for _ in range(90):
            try:
                call(*probe,**dict(timeout=8))
                break
            except subprocess.CalledProcessError:
                if docker('inspect','-f','{{.State.Running}}',cid).strip()!=b'true':raise RuntimeError('database exited')
                time.sleep(1)
        else:
            raise RuntimeError('database startup')
        if engine=='mysql':
            call(*(mysql+['-e','CREATE DATABASE od_recovery']))
            call(*(mysql+['--binary-mode','od_recovery']),**dict(stdin=src))
            tables=call(*(mysql+['-e',"SELECT HEX(table_name) FROM information_schema.tables WHERE table_schema='od_recovery' AND table_type='BASE TABLE'"])).splitlines()
            for table in tables:
                ident=binascii.unhexlify(table).decode().replace(chr(96),chr(96)*2)
                result=call(*(mysql+['od_recovery','-e','CHECK TABLE '+chr(96)+ident+chr(96)]))
                if not result.strip().endswith(b'OK'):
                    raise ValueError('table check failed')
            return int(call(*(mysql+['-e',"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='od_recovery'"])))
        if engine=='postgres':
            call('createdb','-U','postgres','od_recovery')
            call('pg_restore','-U','postgres','--no-owner','--no-acl','--exit-on-error','-d','od_recovery',stdin=src)
            return int(call(*(pg+['-d','od_recovery','-c',"SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')"])))
        call(*(mongo+['rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]});for(let i=0;i<60&&!db.hello().isWritablePrimary;i++)sleep(500);if(!db.hello().isWritablePrimary)quit(1)']))
        call('mongorestore','--numParallelCollections=1','--archive','--gzip','--oplogReplay','--stopOnError','--quiet',stdin=src)
        return int(call(*(mongo+['const d=db.getSiblingDB('+json.dumps(db)+');const cs=d.getCollectionInfos({type:"collection"});for(const c of cs)if(!d.runCommand({validate:c.name,full:true}).valid)quit(1);print(cs.length)'])))
    finally:
        docker('rm','-fv',cid)

if __name__=='__main__':main()
