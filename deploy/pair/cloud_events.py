"""Cloud approval queue and daily audit export. Inputs stay in the private service directory."""
import grp, hashlib, importlib.util, json, os, sqlite3, subprocess, sys, time
from pathlib import Path

root=Path('cloud-events')
def page(kind,after,since=0):
    data=subprocess.check_output(['/opt/owndock-control/event-reader',kind,after,str(since)],timeout=18)
    return json.loads(data.decode())

def publish(name, data):
    tmp=Path(name+'.new')
    tmp.write_text(json.dumps(data))
    os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    tmp.replace(name+'.json')

def archive(org):
    import audit_archive
    key=hashlib.sha256(org.encode()).hexdigest()
    for path in Path('ops').glob('ops-history-'+key+'.json*'):
        if path.is_file() and not path.is_symlink():
            contents=subprocess.check_output(['runuser','-u','od-control','--','cat',str(path)],timeout=10)
            (root/path.name).write_bytes(contents)
    def run(args,**kw):
        kw.setdefault('stdout',subprocess.PIPE)
        return subprocess.run(args,check=True,timeout=600,**kw).stdout
    os.environ['OWNDOCK_SEAL_PEER']='1'
    os.environ['RESTIC_PASSWORD_FILE']='/etc/owndock-pair/control-recovery.key'
    os.environ['RESTIC_REPOSITORY']=str((root/'repository').resolve())
    restic=['/usr/local/bin/owndock-restic','--no-cache']
    if not (root/'repository/config').exists():
        run(restic+['init'])
    result=audit_archive.write_archive(root,org,None,restic,run,lambda after:page("audit",after))
    publish('cloud-audit',result)

def capacity_events(worker,status):
    for key,label in (('Memory reserve','主机可用内存低于 384 MiB 或采样过期'),
                      ('Scheduled backup','控制平面定时备份异常，请查看任务中心和可用内存'),
                      ('Control storage','控制盘剩余空间不足'),
                      ('Free inodes','控制盘可用文件索引不足 5%'),
                      ('Disk reserve','主机剩余空间低于 2 GiB 或采样过期'),
                      ('Replica redundancy','双节点副本冗余'),
                      ('Alternate ingress','备用私网入口')):
        if key in status['probes']:worker.observe(label,status['probes'][key]==0)

def approvals(org,preview):
    spec=importlib.util.spec_from_file_location('ops_worker',Path(__file__).with_name('ops-worker.py'))
    worker=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    worker.root=root
    worker.conn=sqlite3.connect(str(root/'notifications.db'))
    worker.sql=worker.conn.execute
    worker.conn.executescript("""
    create table if not exists seen(id text primary key,state text);
    create table if not exists queue(message text);
    create table if not exists sent(delivered integer);
    """)
    worker.sql('create table if not exists probes(name text primary key,failures integer)')
    status=json.loads(Path('ops/status.json').read_text())
    with worker.conn:
        import resilience
        resilience.remind(worker,status,int(time.time()))
        capacity_events(worker,status)
        for key in ('API','Web','Prometheus','Loki','Registry','Build Worker','Cloud hosts','Private routes','Offsite backup','Volume sync','Cloud audit'):
            if key in status['probes']:
                worker.observe(key,status['probes'][key]==0)
        for key,value in status.get('disks',{}).items():
            if key in ('Control','Build host'):
                worker.observe('Disk '+key+' ≥ 85%',0<=value<85)
    jobs=Path('cloud-jobs.json')
    if jobs.exists():
        with worker.conn:
            for job in reversed(json.loads(jobs.read_text())['jobs'][:50]):
                if job['action'] not in ('db_plan','db_backup','db_restore','db_replay') or job['state'] not in ('failed','interrupted','ok'):
                    continue
                key='database/'+job['action']+'/'+job['source']
                last=worker.sql('select state from seen where id=?',(key,)).fetchone()
                state=str(job['started'])+'/'+job['state']
                if last and int(last[0].split('/')[0])>=job['started']:
                    continue
                if job['state']!='ok' or (last and not last[0].endswith('/ok')):
                    label={'db_plan':'登记','db_backup':'备份','db_restore':'恢复验证','db_replay':'时间点恢复'}[job['action']]
                    worker.notify('业务数据库 '+job['source']+' '+label+('已恢复' if job['state']=='ok' else '失败，请检查任务中心'))
                worker.sql('insert or replace into seen values (?,?)',(key,state))
    with worker.conn:
        errors=status.get('recovery',{}).get('errors',{})
        for alias,cfg in status.get('databases',{}).items():
            worker.observe('日志归档 '+alias,not cfg.get('continuous') or alias not in errors)
    worker.approvals(org,lambda after,since:page("approvals",after,since))
    if not preview:
        for ident,message in worker.sql('select rowid,message from queue order by rowid limit 6').fetchall():
            worker.send(message)
            with worker.conn:
                worker.sql('delete from queue where rowid=?',(ident,))
                worker.sql('insert into sent values (?)',(int(time.time()),))
    publish('cloud-notifications',dict(updated=int(time.time()),pending=worker.sql('select count(*) from queue').fetchone()[0],delivered=worker.sql('select count(*) from sent').fetchone()[0]))

if __name__=='__main__':
    os.umask(0o077)
    org=json.loads(Path('state').read_text())['org']
    if sys.argv[1]=='archive':
        archive(org)
    else:
        approvals(org,sys.argv[1]!='deliver')
