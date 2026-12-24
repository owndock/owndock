"""Restricted retained PITR instances. Compatible with the EL7 system interpreter."""
import datetime,fcntl,hashlib,json,os,re,shutil,subprocess,tarfile,tempfile,time
LABEL='net.owndock.recovery'
OWNER='net.owndock.pitr'
TTL='net.owndock.expires'

def unpack(stream,folder,engine):
    names=set()
    pattern={'postgres':r'base\.tar|wal/[0-9A-F]{24}', 'mysql':r'base\.sql|changes\.sql',
             'mongo':r'base\.gz|changes\.bson'}[engine]
    with tarfile.open(fileobj=stream,mode='r|') as archive:
        for item in archive:
            if (item.type not in (tarfile.REGTYPE,tarfile.AREGTYPE) or getattr(item,'sparse',None) or not item.isfile() or item.name in names or len(names)>=256 or
                    not re.match('^('+pattern+r')\Z',item.name) or item.size<0 or item.size>2**30):
                raise ValueError('invalid file')
            names.add(item.name)
            path=os.path.join(folder,item.name)
            if '/' in item.name and not os.path.isdir(os.path.dirname(path)):os.mkdir(os.path.dirname(path))
            with open(path,'wb') as dst:shutil.copyfileobj(archive.extractfile(item),dst,131072)
    return names

RENEWALS='/var/lib/owndock-renewals'
def receipt(cid):
    if not re.match(r'^[a-f0-9]{64}\Z',cid):raise ValueError('cid')
    return os.path.join(RENEWALS,cid)

def query(docker,key):
    name='od-recovery-'+key
    ids=docker('ps','-aq','--no-trunc','--filter','name=^/'+name+'$').decode().splitlines()
    if not ids:return None
    obj=json.loads(docker('inspect','--type','container',ids[0]))[0]
    labels=obj['Config']['Labels'] or {}
    if (obj['Name']!='/'+name or obj['HostConfig']['NetworkMode']!='none' or
        labels.get(LABEL)!=key or labels.get(OWNER) not in ('mysql','postgres','mongo')):
        raise ValueError('identity')
    expiry=int(labels[TTL])
    path=receipt(obj['Id'])
    if os.path.exists(path):
        with open(path) as f:expiry=max(expiry,int(f.read()))
    return obj['Id'],labels[OWNER],expiry,obj['State']['Status']

def pg_start(docker,cid):
    docker('exec','-u','postgres',cid,'pg_ctl','-D','/var/lib/postgresql/data','-l','/tmp/pg.log','-w','start')
    for _ in range(60):
        if docker('exec',cid,'psql','-U','postgres','-At','-c','select pg_is_in_recovery() and pg_is_wal_replay_paused()').strip()==b't':return
        time.sleep(1)
    raise ValueError('target not reached')

def replay(docker,cid,engine,folder,meta,names):
    def call(*args,**kwargs):return docker('exec','-i',cid,*args,**kwargs)
    def load(name,*cmd):
        with open(os.path.join(folder,name),'rb') as src:call(*cmd,**dict(stdin=src))
    target=meta['target']
    iso=datetime.datetime.utcfromtimestamp(target).strftime('%Y-%m-%d %H:%M:%S')
    if engine=='postgres':
        docker('cp',os.path.join(folder,'wal'),cid+':/tmp/wal')
        load('base.tar','sh','-ec','cd "$PGDATA"; tar xf -; touch recovery.signal; chown -R postgres:postgres "$PGDATA" /tmp/wal; chmod 700 "$PGDATA"')
        call('sh','-ec',"""printf "\\nrestore_command = 'cp /tmp/wal/%%f %%p'\\nrecovery_target_time = '$1+00'\\nrecovery_target_action = 'pause'\\nlisten_addresses = ''\\n" >> "$PGDATA/postgresql.auto.conf" """,'sh',iso)
        pg_start(docker,cid)
    elif engine=='mysql':
        if names!={'base.sql','changes.sql'}:raise ValueError('SQL missing')
        for _ in range(90):
            try:
                call('mysql','-h127.0.0.1','-uroot','-e','SELECT 1')
                break
            except subprocess.CalledProcessError:time.sleep(1)
        else:raise ValueError('startup')
        load('base.sql','mysql','-uroot','--binary-mode')
        load('changes.sql','mysql','-uroot','--binary-mode')
    else:
        time.sleep(5)
        call('mongosh','--quiet','--eval','rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]});for(let i=0;i<60&&!db.hello().isWritablePrimary;i++)sleep(500);if(!db.hello().isWritablePrimary)quit(1)')
        load('base.gz','mongorestore','--numParallelCollections=1','--archive','--gzip','--oplogReplay','--stopOnError','--quiet')
        call('mkdir','/tmp/empty')
        docker('cp',os.path.join(folder,'changes.bson'),cid+':/tmp/changes.bson')
        call('mongorestore','--oplogReplay','--oplogFile=/tmp/changes.bson','--oplogLimit='+str(target)+':0','--stopOnError','--quiet','/tmp/empty')
        call('rm','/tmp/changes.bson')

def operate(meta,src,docker,check):
    key=meta['id']
    if not re.match(r'^[0-9a-f]{32}\Z',key):raise ValueError('id')
    action=meta['op']
    with open('/run/od-restore.lock','a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except IOError:raise ValueError('busy')
        row=query(docker,key)
        if action=='create':
            if row or len(docker('ps','-aq','--filter','label='+OWNER).splitlines())>=3:raise ValueError('busy')
            return create(meta,src,docker,check)
        if not row:return 'missing'
        cid,engine,expires,state=row
        if action=='deadline':return dict(state=state,expires=expires)
        if action=='inspect':return state
        if action=='renew':
            old,new=meta['previous'],meta['expires']
            if (type(old)!=int or type(new)!=int or state not in ('running','exited') or
                expires<=time.time() or expires not in (old,new) or new-old not in (86400,604800,1209600,2592000)):
                raise ValueError('deadline')
            path=receipt(cid)
            if not os.path.isdir(RENEWALS):os.mkdir(RENEWALS,0o700)
            with open(path+'.tmp','w') as f:
                f.write(str(new))
                f.flush()
                os.fsync(f.fileno())
            os.rename(path+'.tmp',path)
            return state
        if action=='delete' or (action=='expire' and expires<=time.time()):
            docker('rm','-fv',cid)
            if len(cid)==64 and os.path.exists(receipt(cid)):os.unlink(receipt(cid))
            return 'missing'
        if action=='stop' and state=='running':
            if engine=='postgres':docker('exec','-u','postgres',cid,'pg_ctl','-D','/var/lib/postgresql/data','-m','fast','-w','stop')
            docker('stop','-t','2' if engine=='postgres' else '40',cid)
            return 'exited'
        if action=='start' and state=='exited' and expires>time.time():
            check(engine,0)
            docker('start',cid)
            try:
                if engine=='postgres':pg_start(docker,cid)
                else:
                    probe=['mysql','-uroot','-h127.0.0.1','-e','select 1'] if engine=='mysql' else ['mongosh','--quiet','--eval','if(!db.hello().isWritablePrimary)quit(1)']
                    for _ in range(60):
                        try:
                            docker('exec',cid,*probe)
                            break
                        except subprocess.CalledProcessError:time.sleep(1)
                    else:raise ValueError('startup')
                return 'running'
            except Exception:
                docker('stop',cid)
                raise
        raise ValueError('transition')

def create(m,src,docker,check):
    key,engine,size=m['id'],m['engine'],m['size']
    if (type(size)!=int or not 0<size<=2**30 or type(m['target'])!=int or not 0<m['target']<=time.time() or
        type(m['expires'])!=int or not time.time()<m['expires']<=time.time()+31*86400 or
        not re.match(r'^[a-zA-Z][a-zA-Z0-9_]{0,62}\Z',m['database'])):raise ValueError('header')
    with open('/etc/owndock-pair/restore-images.json') as f:pin=json.load(f).get(engine)
    image=pin[0] if isinstance(pin,list) else pin
    if not image or m['image']!=image:raise ValueError('image')
    check(engine,size)
    folder=tempfile.mkdtemp(dir='/var/tmp')
    try:
        with tempfile.TemporaryFile(dir='/var/tmp') as tmp:
            digest=hashlib.sha256()
            left=size
            while left:
                chunk=src.read(min(left,131072))
                if not chunk:raise ValueError('short read')
                left-=len(chunk)
                digest.update(chunk)
                tmp.write(chunk)
            if digest.hexdigest()!=m['digest']:raise ValueError('digest')
            tmp.seek(0)
            names=unpack(tmp,folder,engine)
        import signal
        signal.alarm(0)
        check(engine,size)
        options={'mysql':['-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes'],'mongo':[],'postgres':['--entrypoint','sleep']}[engine]
        args={'mysql':['--skip-log-bin','--event-scheduler=OFF','--performance-schema=OFF','--innodb-buffer-pool-size=32M'],
              'mongo':['mongod','--replSet','rs0','--bind_ip','127.0.0.1','--wiredTigerEngineConfigString','cache_size=64M','--setParameter','diagnosticDataCollectionEnabled=false'],
              'postgres':['infinity']}[engine]
        cid=docker('run','--network=none','--pull=never','--security-opt=no-new-privileges','--pids-limit=160','--cpus=0.6',
            '--oom-score-adj=850','--memory=192m' if engine=='postgres' else '--memory=480m','-e','GOMAXPROCS=1','-e','GOMEMLIMIT=48MiB',
            '--label',LABEL+'='+key,'--label',OWNER+'='+engine,'--label',TTL+'='+str(m['expires']),'--name','od-recovery-'+key,
            '-d',*(options+[image]+args)).decode().strip()
        try:
            replay(docker,cid,engine,folder,m,names)
            if query(docker,key)[3]!='running':raise ValueError('stopped')
            return 'running'
        except Exception:
            docker('rm','-fv',cid)
            raise
    finally:shutil.rmtree(folder)
