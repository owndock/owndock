"""Cloud-owned health and verified backup status. Runs as the control service user."""
import datetime,json,os,shutil,time,urllib.request,urllib.error
from pathlib import Path

root=Path('ops')
client=urllib.request.build_opener(urllib.request.ProxyHandler({}))
checks={'API':(18000,'/api/v1/projects',401),'Web':(5173,'/',200),'Loki':(13100,'/ready',200),'Prometheus':(19090,'/-/ready',200),'Registry':(15099,'/v2/',401)}

def probe(port,path,expected):
    try:
        with client.open('http://127.0.0.1:'+str(port)+path,timeout=3) as r:return r.status==expected
    except urllib.error.HTTPError as e:return e.code==expected
    except OSError:return False

def read(path):
    try:return json.loads(path.read_text())
    except (ValueError,OSError):return {}

def fresh_sample(stamp,limit):
    # Sample the clock after reading the file. A writer may have completed during a probe.
    return 0<=int(time.time())-stamp<=limit

def capacity_checks(hosts):
    import importlib.util
    spec=importlib.util.spec_from_file_location('guard',Path(__file__).with_name('guard.py'))
    guard=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    fresh=[h for h in hosts.values() if h.get('online') and fresh_sample(h.get('updated',0),30)]
    return {'Memory reserve':0 if len(fresh)>=2 and all(h.get('memory_bytes',0)>=guard.RESERVE*guard.MIB for h in fresh) else 3,
            'Disk reserve':0 if len(fresh)>=2 and all(h.get('disk_bytes',0)>=guard.DISK for h in fresh) else 3}

def storage_checks(path):
    # Filesystems can exhaust inodes even with plenty of free bytes.
    try:
        fs=os.statvfs(path)
    except OSError:
        return {'Control storage':3}
    result={'Control storage':0 if fs.f_bavail*fs.f_frsize>=2*1024**3 else 3}
    if fs.f_files:
        result['Free inodes']=0 if fs.f_favail*100>=5*fs.f_files else 3
    return result

def drill_rows(cloud,manual):
    rows=[j for j in cloud if j['action'] in ('db_restore','db_replay','restore')]
    return sorted(rows+manual,key=lambda r:r.get('finished') or r['started'],reverse=True)[:200]

def lifecycle(rows):
    # During rolling upgrades older APIs only forward the job event schema.
    events=[]
    for i,row in enumerate(rows):
        prefix='drill_'+row['action']+'_'+row.get('node','unknown')
        common=dict(source=row.get('source',''),engine=row.get('engine',''),actor=row['actor'],
                    snapshot=str(i),size=0,records=0)
        events.append(dict(common,action=prefix,started=row['started'] or row['finished'],state=row['state']))
        if 'duration_ms' in row:
            events.append(dict(common,action='drill_finished',started=row['started']+round(row['duration_ms']/1000),state=row['state']))
    return events

def ref_checks():
    # No credentials or outbound GitHub requests. A functioning resolver denies
    # anonymous requests on each configured loopback socket.
    env=Path('refs.env')
    if not env.is_file():
        return {}
    try:
        flags=env.read_text().splitlines()
    except (OSError,UnicodeError):
        return {}
    result={}
    if any(line.startswith('OWNDOCK_WORKER_SOURCE_ID=') for line in flags):
        result['Git primary']=(19846,'/ref',403)
        if 'OWNDOCK_WORKER_REF_STANDBY=1' in flags:
            result['Git standby']=(19847,'/ref',403)
    return result

def backup_checks(jobs):
    # Do not clear a previous failure while the next run is still in progress.
    attempts=[]
    for job in jobs:
        if job.get('action')!='backup' or job.get('actor')!='timer':continue
        state=job.get('state')
        if state=='running':continue
        if state=='ok':break
        attempts.append(state)
        if len(attempts)==2:break
    return {'Scheduled backup':3 if len(attempts)>=2 or any(
        s in ('failed','interrupted') for s in attempts) else 0}

def update():
    now=int(time.time())
    prior=read(root/'status.json')
    worker=read(root/'builder-pulse.json') or read(root/'builder-status.json')
    fresh=fresh_sample(worker.get('updated',0),90)
    status=dict(jobs=worker.get('jobs',[]),pending=worker.get('pending',0),delivered=worker.get('delivered',0))
    if Path('builder-history.json').exists():
        status['delivered']+=read(Path('builder-history.json')).get('delivered',0)
    cloud=read(Path('cloud-jobs.json')).get('jobs',[])
    if Path('upgrade-state.json').exists():status['upgrade']=read(Path('upgrade-state.json'))
    status['recovery']=read(Path('recovery-status.json'))
    status['databases']=read(Path('database-catalog.json'))
    for job in cloud:
        if job['action']=='db_backup' and job['state']=='ok' and job['started']<=now-job.get('days',14)*86400:
            job['state']='expired'
    known={(j['started'],j['action']) for j in cloud}
    old=[j for j in status['jobs'] if (j['started'],j['action']) not in known]
    status['jobs']=sorted(cloud+old,key=lambda j:j['started'],reverse=True)[:50]
    status['drills']=drill_rows(cloud,read(Path('drills.json')) or [])
    if Path('legacy-drill-events').exists():
        status['jobs'].extend(lifecycle(status['drills']))
        for item in status['recovery'].get('instances',[]):
            status['jobs'].append(dict(action='drill_instance_'+item.get('node','control'),snapshot=item['id'],
                state='ok',source=item['source'],engine=item['engine'],actor='system',started=item['target'],size=0,records=0))
    probes=worker.get('probes',{}) if fresh else {}
    probes['Build Worker']=probes.get('Build Worker',0) if fresh else prior.get('probes',{}).get('Build Worker',0)+1
    catalog=read(root/'pair-catalog.json')
    if catalog:
        probes['Private routes']=0 if fresh_sample(catalog.get('updated',0),45) and all(
            not (i.get('rule') or {}).get('enabled') or i['local'] or i['peer'] for i in catalog.get('items',[])) else 3
    if Path('cloud-audit.json').exists():
        probes.pop('审计归档',None)
    for name,args in {**checks,**ref_checks()}.items():
        probes[name]=0 if probe(*args) else prior.get('probes',{}).get(name,0)+1
    last=read(Path('verified-backup.json'))
    probes.update(backup_checks(cloud))
    probes['Offsite backup']=0 if fresh_sample(last.get('verified',0),93600) else 3
    enabled=[x.get('rule') or {} for x in catalog.get('items',[]) if (x.get('rule') or {}).get('enabled')]
    if enabled:
        probes['Replica redundancy']=0 if fresh_sample(catalog.get('updated',0),45) and all(
            x.get('local') and x.get('peer') for x in catalog['items'] if (x.get('rule') or {}).get('enabled')) else 3
        if Path('/etc/systemd/system/od-ingress.service').exists():
            ports=[r['listen'] for r in enabled if r.get('listen') in (20800,20803,20806,20809) or r.get('listen') in range(21000,21064)]
            probes['Alternate ingress']=0 if len(ports)==len(enabled) and all(probe(p+1000,'/.owndock-ready',204) for p in ports) else 3
    report=read(Path('cloud-capacity.json'))
    probes.update(capacity_checks(report.get('hosts',{})))
    if report.get('organization_id'):
        builder=read(root/'builder-capacity.json')
        hosts=builder.get('hosts',{}) if builder.get('organization_id')==report['organization_id'] else {}
        hosts.update(report['hosts'])
        tmp=root/'capacity.tmp'
        tmp.write_text(json.dumps(dict(organization_id=report['organization_id'],hosts=hosts)))
        tmp.replace(root/'capacity-status.json')
        probes['Cloud hosts']=0 if sum(fresh_sample(h['updated'],30) for h in report['hosts'].values())>=2 else 3
    mirror=read(Path('mirror-status.json'))
    if mirror:
        probes['Volume sync']=0 if all(-60<=now-mirror[key]<=1200 for key in ('captured','updated')) else 3
    archive=read(Path('cloud-audit.json'))
    if archive:
        probes['Cloud audit']=0 if fresh_sample(archive['verified'],93600) else 3
    notify=read(Path('cloud-notifications.json'))
    if notify:
        probes['Approvals']=0 if fresh_sample(notify['updated'],120) else 3
        status['pending']+=notify['pending']
        status['delivered']+=notify['delivered']
    probes.update(storage_checks('.'))
    usage=shutil.disk_usage('.')
    disks=worker.get('disks',{}) if fresh else {}
    disks['Control']=round(100*usage.used/usage.total)
    next_run=datetime.datetime.now().replace(hour=4,minute=35,second=0,microsecond=0)
    if next_run.timestamp()<=now:next_run+=datetime.timedelta(days=1)
    status.update(updated=int(time.time()),probes=probes,disks=disks,next_backup=int(next_run.timestamp()))
    tmp=root/'cloud-status.tmp'
    tmp.write_text(json.dumps(status))
    tmp.replace(root/'status.json')

if __name__=='__main__':
    os.umask(0o077)
    import sys
    while True:
        update()
        if '--once' in sys.argv:break
        time.sleep(12)
