"""Allowlisted Docker databases. Only encrypted Restic repositories leave the host."""
import hashlib, json, os, re, shutil, subprocess, tempfile, time, uuid
from pathlib import Path

CONFIG = Path('/etc/owndock-pair/databases.json')
RESTIC = '/usr/local/bin/owndock-restic'
KEY = '/etc/owndock-pair/control-recovery.key'
PEER = ['ssh','-T','-F','/etc/owndock-pair/control-backup.conf','peer']
ENGINES = ('mysql','postgres','mongo')

def sources():
    if not CONFIG.exists():
        return {}
    if CONFIG.stat().st_uid != 0 or CONFIG.stat().st_mode & 0o077:
        raise ValueError('unsafe registry')
    data = json.loads(CONFIG.read_text())
    return validate_sources(data)

def validate_sources(data):
    for name, cfg in data.items():
        if not re.fullmatch('[a-z][a-z0-9-]{0,47}',name) or cfg['engine'] not in ENGINES:
            raise ValueError('invalid database')
        if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}',cfg['container']) or cfg['container']=='od-cloud-db':
            raise ValueError('invalid container')
        if not re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{0,62}',cfg['database']):
            raise ValueError('invalid database name')
        if not re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{0,62}',cfg.get('user','backup')):
            raise ValueError('invalid user')
    return data

def run(args, **kw):
    kw.setdefault('stdout',subprocess.PIPE)
    kw.setdefault('stderr',subprocess.PIPE)
    kw.setdefault('timeout',1800)
    return subprocess.run(args,check=True,**kw).stdout

def docker(*args, **kw):
    return run(['docker']+list(args),**kw)

def dump(cfg, output):
    engine, db = cfg['engine'],cfg['database']
    target = cfg['container']
    if cfg.get('managed'):
        obj=json.loads(docker('inspect','--type','container',target))[0]
        labels=obj['Config'].get('Labels') or {}
        if (labels.get('net.owndock.organization_id')!=json.loads(Path('state').read_text())['org'] or
            labels.get('net.owndock.database')!=engine+'/'+db+'/'+cfg['user']):
            raise ValueError('registration changed')
        target=obj['Id']
    image = docker('inspect','--type','container','-f','{{.Image}}',target).decode().strip()
    if engine=='mysql':
        auth='--defaults-extra-file=/run/secrets/owndock.cnf'
        query="SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND TABLE_TYPE='BASE TABLE' AND ENGINE!='InnoDB'"
        if docker('exec',target,'mysql',auth,'-BN',db,'-e',query).strip()!=b'0':
            raise ValueError('non-transactional tables')
        args=['mysqldump',auth,'--single-transaction','--quick','--skip-lock-tables','--no-tablespaces','--set-gtid-purged=OFF','--routines','--events','--triggers',db]
    elif engine=='postgres':
        args=['env','PGPASSFILE=/run/secrets/owndock.pgpass','pg_dump','-h','127.0.0.1','-w','-U',cfg.get('user','backup'),'-Fc',db]
    else:
        args=['mongodump','--config=/run/secrets/owndock.yaml','--oplog','--archive','--gzip','--quiet']
    with output.open('wb') as out:
        docker('exec',target,*args,stdout=out)
    if not output.stat().st_size or not re.fullmatch('sha256:[0-9a-f]{64}',image):
        raise ValueError('empty dump or invalid image')
    return image

def validate(engine,db,image,path):
    # A new, unreachable instance for every replay. No host mounts or live credentials.
    name='od-replay-'+uuid.uuid4().hex[:16]
    extra={'mysql':['-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes'],
           'postgres':['-e','POSTGRES_HOST_AUTH_METHOD=trust'],
           'mongo':[]}[engine]
    flags={'mysql':['--performance-schema=OFF','--innodb-buffer-pool-size=32M','--skip-log-bin'],
           'postgres':[], 'mongo':['mongod','--bind_ip','127.0.0.1','--replSet','rs0','--wiredTigerCacheSizeGB','0.25']}[engine]
    def call(*args,**kw):
        return docker('exec','-i',name,*args,**kw)
    cid=docker('run','--oom-score-adj=850','--pull=never','--network','none','--memory',('160m' if engine=='postgres' else '768m'),'--cpus','1','--pids-limit','256','--security-opt','no-new-privileges','-d','--name',name,*extra,image,*flags).decode().strip()
    try:
        mysql=['mysql','-uroot','-BN']
        pg=['psql','-U','postgres','-At','-v','ON_ERROR_STOP=1']
        mongo=['mongosh','--quiet','--eval']
        probe={'mysql':mysql+['-h127.0.0.1','-e','SELECT 1'],
               'postgres':pg+['-h','127.0.0.1','-c','SELECT 1'],
               'mongo':mongo+['db.hello().ok']}[engine]
        for _ in range(90):
            try:
                call(*probe,timeout=8)
                break
            except subprocess.CalledProcessError:
                time.sleep(1)
        else:
            raise TimeoutError('database startup')
        with path.open('rb') as src:
            if engine=='mysql':
                call(*mysql,'-e','CREATE DATABASE od_recovery')
                call(*mysql,'--binary-mode','od_recovery',stdin=src)
                tables=call(*mysql,'-e',"SELECT HEX(table_name) FROM information_schema.tables WHERE table_schema='od_recovery' AND table_type='BASE TABLE'").splitlines()
                for table in tables:
                    ident=bytes.fromhex(table.decode()).decode().replace(chr(96),chr(96)*2)
                    result=call(*mysql,'od_recovery','-e','CHECK TABLE '+chr(96)+ident+chr(96))
                    if not result.strip().endswith(b'OK'):
                        raise ValueError('table check failed')
                return int(call(*mysql,'-e',"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='od_recovery'"))
            if engine=='postgres':
                call('createdb','-U','postgres','od_recovery')
                call('pg_restore','-U','postgres','--no-owner','--no-acl','--exit-on-error','-d','od_recovery',stdin=src)
                return int(call(*pg,'-d','od_recovery','-c',"SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')"))
            call(*mongo,'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]});for(let i=0;i<60&&!db.hello().isWritablePrimary;i++)sleep(500);if(!db.hello().isWritablePrimary)quit(1)')
            call('mongorestore','--archive','--gzip','--oplogReplay','--stopOnError','--quiet',stdin=src)
            return int(call(*mongo,'const d=db.getSiblingDB('+json.dumps(db)+');const cs=d.getCollectionInfos({type:"collection"});for(const c of cs)if(!d.runCommand({validate:c.name,full:true}).valid)quit(1);print(cs.length)'))
    finally:
        docker('rm','-fv',cid)

def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''):
            h.update(chunk)
    return h.hexdigest()

def process(job, cfg, prior=None, replay=True, export=None, validator=None):
    with tempfile.TemporaryDirectory(dir='.') as tmp:
        base=Path(tmp).resolve()
        env=dict(os.environ,RESTIC_PASSWORD_FILE=KEY,RESTIC_REPOSITORY=str(base/'repo'),GOMAXPROCS='1',GOMEMLIMIT='80MiB')
        def restic(*args):
            run([RESTIC,'--no-cache']+list(args),cwd=str(base),env=env)
        package=base/'package'
        if prior is None:
            image=dump(cfg,base/'dump')
            meta=dict(source=job['source'],engine=cfg['engine'],database=cfg['database'],image=image,sha256=digest(base/'dump'))
            (base/'meta').write_text(json.dumps(meta))
            restic('init')
            restic('backup','--quiet','dump','meta')
            restic('check','--read-data')
            run(['tar','-cf','package','repo'],cwd=str(base))
            pin=digest(package)
            with package.open('rb') as stream:
                receipt=run(PEER+['db-store-'+str(cfg.get('days',14))],stdin=stream).decode().strip()
            if receipt!=pin:
                raise ValueError('receipt mismatch')
            job.update(snapshot=pin,size=package.stat().st_size)
            shutil.rmtree(str(base/'repo'))
        else:
            pin=prior['snapshot']
            if not re.fullmatch('[a-f0-9]{64}',pin) or prior['source']!=job['source']:
                raise ValueError('snapshot mismatch')
            job['size']=prior['size']
        with package.open('wb') as stream:
            run(PEER+['db-fetch-'+pin],stdout=stream)
        if digest(package)!=pin:
            raise ValueError('corrupt package')
        run(['tar','-xf','package','repo'],cwd=str(base))
        restic('check','--read-data')
        restic('restore','latest','--target','check','--verify')
        meta=json.loads((base/'check/meta').read_text())
        path=base/'check/dump'
        if (meta['source'],meta['engine'],meta['database'],meta['sha256'])!=(job['source'],cfg['engine'],cfg['database'],digest(path)):
            raise ValueError('archive mismatch')
        if export is not None:
            if prior is None:
                raise ValueError('pinned snapshot required')
            with path.open('rb') as stream:
                shutil.copyfileobj(stream,export)
            return
        if replay:
            job['records']=(validator or validate)(meta['engine'],meta['database'],meta['image'],path)
            if not job['records']:
                raise ValueError('no objects restored')
