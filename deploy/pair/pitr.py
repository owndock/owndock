"""Bounded native log windows. Use only on dedicated database instances."""
import datetime,json,os,re,subprocess,time,uuid
from pathlib import Path
from native_db import docker,run,digest

def exec_db(cid,*args,**kw):
    return docker('exec','-i',cid,*args,**kw)

def cpout(cid,path,dest):
    docker('cp',cid+':'+path,str(dest))

def begin(cid,engine,database,root):
    if not re.fullmatch('[A-Za-z][A-Za-z0-9_]{0,62}',database):raise ValueError('invalid database')
    root.mkdir(mode=0o700)
    info=dict(engine=engine,database=database,source=cid)
    if engine=='postgres':
        # A physical base includes the entire cluster and needs replication privileges.
        with (root/'base.tar').open('wb') as out:
            exec_db(cid,'env','PGPASSFILE=/run/secrets/owndock.pgpass','pg_basebackup','-h','127.0.0.1','-U','postgres','-w','-D','-','-Ft','-X','fetch','-c','fast','--no-manifest',stdout=out)
        info['wal']=pg(cid,"SELECT pg_walfile_name(pg_current_wal_lsn())")
    elif engine=='mysql':
        auth='--defaults-extra-file=/run/secrets/owndock.cnf'
        if exec_db(cid,'mysql',auth,'-BN',database,'-e',"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND TABLE_TYPE='BASE TABLE' AND ENGINE!='InnoDB'").strip()!=b'0':
            raise ValueError('requires InnoDB')
        with (root/'base.sql').open('wb') as out:
            exec_db(cid,'mysqldump',auth,'--single-transaction','--source-data=2','--set-gtid-purged=OFF','--no-tablespaces','--routines','--events','--databases',database,stdout=out)
        with (root/'base.sql').open('rb') as f:
            marker=re.search(rb"SOURCE_LOG_FILE='([A-Za-z0-9_.-]+)', SOURCE_LOG_POS=(\d+)",f.read(65536))
        if not marker:raise ValueError('missing coordinates')
        info.update(file=marker[1].decode(),position=int(marker[2]))
    elif engine=='mongo':
        anchor=mongo_ts(cid)
        with (root/'base.gz').open('wb') as out:
            exec_db(cid,'mongodump','--config=/run/secrets/owndock.yaml','--archive','--gzip','--oplog','--quiet',stdout=out)
        # Require a quiescent base boundary for this bounded export.
        info['anchor']=mongo_ts(cid)
        if anchor!=info['anchor']:raise ValueError('MongoDB base boundary changed, quiesce writes and retry')
    else:raise ValueError('unknown engine')
    info['start']=int(time.time())+1
    return info

def pg(c,sql):
    return exec_db(c,'psql','-U','postgres','-At','-v','ON_ERROR_STOP=1','-c',sql).decode().strip()

def mongo_ts(c,first=False):
    cmd='const t=db.getSiblingDB("local").oplog.rs.find().sort({$natural:'+('1' if first else '-1')+'}).limit(1).next().ts;print(t.getHighBitsUnsigned()+":"+t.getLowBitsUnsigned())'
    return list(map(int,exec_db(c,'mongosh','--quiet','--eval',cmd).decode().strip().split(':')))

def finish(info,root,incremental=False):
    cid=info['source']
    info['end']=int(time.time())
    if info['engine']=='postgres':
        if incremental:
            pg(cid,"SELECT pg_create_restore_point('owndock_archive')")
        last=pg(cid,"SELECT pg_walfile_name(pg_switch_wal())")
        start=info['wal']
        size=int(pg(cid,"SELECT pg_size_bytes(current_setting('wal_segment_size'))"))
        per=2**32//size
        def seq(x):
            if not re.fullmatch('[A-F0-9]{24}',x):raise ValueError('bad WAL')
            return int(x[8:16],16)*per+int(x[16:],16)
        def filename(i):return start[:8]+'%08X%08X'%divmod(i,per)
        if last[:8]!=start[:8] or not 0<=seq(last)-seq(start)<64:
            raise ValueError('split WAL window')
        (root/'wal').mkdir()
        info['next_wal']=filename(seq(last)+1)
        for index in range(seq(start),seq(last)+1):
            name=filename(index)
            cpout(cid,'/var/lib/postgresql/data/pg_wal/'+name,root/'wal'/name)
    elif info['engine']=='mysql':
        rows=exec_db(cid,'mysql','--defaults-extra-file=/run/secrets/owndock.cnf','-BN','-e','FLUSH BINARY LOGS; SHOW BINARY LOGS').decode().splitlines()
        names=[line.split()[0] for line in rows][:-1]
        files=names[names.index(info['file']):]
        for i,name in enumerate(files):
            if not re.fullmatch('[A-Za-z0-9_-]+[.][0-9]+',name) or int(name.split('.')[-1])!=int(files[0].split('.')[-1])+i:
                raise ValueError('missing binlog')
            cpout(cid,'/var/lib/mysql/'+name,root/name)
        info['logs']=files
        info['next_file']=rows[-1].split()[0]
        if not files or info['next_file'].rsplit('.',1)[0]!=files[0].rsplit('.',1)[0] or int(info['next_file'].split('.')[-1])!=int(files[-1].split('.')[-1])+1:
            raise ValueError('broken binlog chain')
    else:
        if mongo_ts(cid,True)>info['anchor']:raise ValueError('oplog rolled over')
        t,i=info['anchor']
        u,j=info['next_anchor']=mongo_ts(cid)
        if [u,j]<[t,i]:raise ValueError('oplog moved backwards')
        query=json.dumps({'ts':{'$gte':{'$timestamp':{'t':t,'i':i}},'$lte':{'$timestamp':{'t':u,'i':j}}}})
        tmp='/tmp/od-'+uuid.uuid4().hex
        try:
            exec_db(cid,'mongodump','--config=/run/secrets/owndock.yaml','--db=local','--collection=oplog.rs','--query',query,'--out',tmp,'--quiet')
            cpout(cid,tmp+'/local/oplog.rs.bson',root/'oplog.bson')
            # Exclude the anchor itself, which was already in the base.
            with (root/'oplog.bson').open('rb') as src:
                length=int.from_bytes(src.read(4),'little')
                if length<5:raise ValueError('bad anchor')
                src.seek(length)
                with (root/'changes.bson').open('wb') as out:
                    import shutil
                    shutil.copyfileobj(src,out)
            if mongo_ts(cid,True)>[t,i]:raise ValueError('oplog rolled over')
            (root/'oplog.bson').unlink()
        finally:exec_db(cid,'rm','-rf',tmp)
    if (root/'pending').exists():(root/'pending').unlink()
    info['files']={str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file()}
    (root/'window.json').write_text(json.dumps(info))

def replay(root,target,image,check,retain=None):
    info=json.loads((root/'window.json').read_text())
    if not info['start']<=target<=info['end']:raise ValueError('outside captured window')
    if {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p.name!='window.json'}!=set(info['files']):
        raise ValueError('incomplete log window')
    for name,sha in info['files'].items():
        if digest(root/name)!=sha:raise ValueError('corrupt window')
    engine=info['engine']
    iso=datetime.datetime.utcfromtimestamp(target).strftime('%Y-%m-%d %H:%M:%S')
    options={'mysql':['-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes'],'mongo':[],'postgres':['--entrypoint','sleep']}[engine]
    args={'mysql':['--skip-log-bin','--event-scheduler=OFF'],'mongo':['mongod','--bind_ip','127.0.0.1','--replSet','rs0'],'postgres':['infinity']}[engine]
    if retain:options+=['--label','net.owndock.recovery='+retain,'--name','od-recovery-'+retain]
    keep=False
    cid=docker('run','--oom-score-adj=850','--cpus=0.6','--pids-limit=160','--security-opt=no-new-privileges','--network','none','--memory=192m' if engine=='postgres' else '--memory=800m','--pull=never','-d',*options,image,*args).decode().strip()
    try:
        if engine=='postgres':
            docker('cp',str(root/'wal'),cid+':/tmp/wal')
            with (root/'base.tar').open('rb') as src:
                exec_db(cid,'sh','-ec','cd "$PGDATA"; tar xf -; touch recovery.signal; chown -R postgres:postgres "$PGDATA" /tmp/wal; chmod 700 "$PGDATA"',stdin=src)
            pgdata='/var/lib/postgresql/data'
            config="restore_command = 'cp /tmp/wal/%f %p'\nrecovery_target_time = '"+iso+"+00'\nrecovery_target_action = 'pause'\nlisten_addresses = ''\n"
            exec_db(cid,'sh','-c','cat >>"$PGDATA/postgresql.auto.conf"',input=config.encode())
            docker('exec','-u','postgres',cid,'pg_ctl','-D',pgdata,'-l','/tmp/pg.log','-w','start')
            for _ in range(60):
                if pg(cid,'select pg_is_in_recovery() and pg_is_wal_replay_paused()')=='t':break
                time.sleep(1)
            else:raise ValueError('WAL did not reach target')
        elif engine=='mysql':
            mysql=['mysql','-uroot','--binary-mode']
            for _ in range(60):
                try:exec_db(cid,*mysql,'-h127.0.0.1','-e','select 1');break
                except subprocess.CalledProcessError:time.sleep(1)
            with (root/'base.sql').open('rb') as src:exec_db(cid,*mysql,stdin=src)
            import tempfile
            with tempfile.TemporaryFile() as sql:
                run([os.getenv('MYSQLBINLOG','mysqlbinlog'),'--start-position='+str(info['position']),'--stop-datetime='+iso,'--database='+info['database']]+[str(root/n) for n in info['logs']],env=dict(os.environ,TZ='UTC'),stdout=sql)
                sql.seek(0)
                exec_db(cid,*mysql,stdin=sql)
        else:
            time.sleep(4)
            exec_db(cid,'mongosh','--quiet','--eval','rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]});sleep(5000)')
            with (root/'base.gz').open('rb') as src:exec_db(cid,'mongorestore','--archive','--gzip','--oplogReplay','--stopOnError','--quiet',stdin=src)
            exec_db(cid,'mkdir','/tmp/empty')
            docker('cp',str(root/'changes.bson'),cid+':/tmp/changes.bson')
            exec_db(cid,'mongorestore','--oplogReplay','--oplogFile=/tmp/changes.bson','--oplogLimit='+str(target)+':0','--stopOnError','--quiet','/tmp/empty')
        check(cid)
        keep=bool(retain)
    finally:
        if not keep:docker('rm','-fv',cid)

def export_snapshot(engine,database,cid,out):
    if engine=='postgres':
        cmd=['pg_dump','-Fc','-U','postgres',database]
    elif engine=='mysql':
        cmd=['mysqldump','-uroot','--single-transaction','--set-gtid-purged=OFF','--no-tablespaces','--routines','--events',database]
    else:
        cmd=['mongodump','--archive','--gzip','--quiet','--db',database]
    with out.open('xb') as stream:
        try:exec_db(cid,*cmd,stdout=stream)
        except BaseException:
            out.unlink()
            raise

def main():
    import argparse
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='operation')
    start=sub.add_parser('begin')
    start.add_argument('source')
    end=sub.add_parser('finish')
    restore=sub.add_parser('restore')
    for action in (start,end,restore):
        action.add_argument('root',type=Path)
    restore.add_argument('target',type=int)
    restore.add_argument('image')
    restore.add_argument('output',type=Path)
    a=parser.parse_args()
    if not a.operation:parser.error('operation required')
    root=a.root.resolve()
    if a.operation=='begin':
        from native_db import sources
        cfg=sources()[a.source]
        obj=json.loads(docker('inspect','--type','container',cfg['container']))[0]
        labels=obj['Config'].get('Labels') or {}
        if cfg.get('managed') and (labels.get('net.owndock.organization_id')!=json.loads(Path('state').read_text())['org'] or
            labels.get('net.owndock.database')!=cfg['engine']+'/'+cfg['database']+'/'+cfg['user']):
            raise ValueError('registration changed')
        info=begin(obj['Id'],cfg['engine'],cfg['database'],root)
        (root/'pending').write_text(json.dumps(info))
        print('start',info['start'])
    elif a.operation=='finish':
        pending=root/'pending'
        info=json.loads(pending.read_text())
        if not re.fullmatch('[a-f0-9]{64}',info['source']):raise ValueError('expected container id')
        finish(info,root)
        print('end',info['end'])
    else:
        info=json.loads((root/'window.json').read_text())
        replay(root,a.target,a.image,lambda cid:export_snapshot(info['engine'],info['database'],cid,a.output))
        print('exported',a.output)

if __name__=='__main__':main()
