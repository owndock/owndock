"""Single writer for encrypted control backups. Never restore over live data."""
import native_db, db_plan, guard
import json, os, re, stat, subprocess, time, grp
from pathlib import Path

history = Path('cloud-jobs.json')
program = '/usr/local/bin/od-control-backup'

def save(jobs):
    tmp = history.with_suffix('.tmp')
    tmp.write_text(json.dumps({'jobs': jobs}))
    os.chown(str(tmp), -1, grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    tmp.replace(history)

def execute(jobs, request):
    action = request['action']
    snapshot = request.get('snapshot', '')
    job = dict(action=action, snapshot=snapshot, started=int(time.time()), state='running',
               actor=request['actor'], size=0, records=0)
    if action.startswith('db_'):
        job['source']=request['name']
    start=time.monotonic()
    if action in ('db_restore','db_replay','restore'):
        job['node']='control'
    jobs.insert(0, job)
    save(jobs)
    try:
        engine=None
        if action in ('db_restore','db_replay','db_start','db_stop','db_delete','db_renew'):
            if action=='db_restore':engine=native_db.sources()[job['source']]['engine']
            else:
                import recovery
                kind='windows' if action=='db_replay' else 'instances'
                row=next(x for x in recovery.load()[kind] if x['id']==snapshot and x['source']==job['source'])
                engine=row['engine']
                job.update(engine=engine,node=row.get('node','control'))
        validator=None
        if action in ('db_restore','db_replay'):
            import dispatch
            job['node']=dispatch.choose(request.get('organization_id'),engine)
            if action=='db_replay':
                request=dict(request,node=job['node'])
            elif job['node']=='peer':validator=dispatch.remote
            save(jobs)
        remote=job.get('node')=='peer' and action in ('db_restore','db_replay','db_start')
        with guard.admission('remote_restore' if remote else action,engine):
            if action=='api_upgrade':
                import online
                online.run(snapshot)
                args=None
            elif action in ('db_replay','db_stop','db_start','db_delete','db_renew'):
                import recovery
                job['snapshot']=recovery.perform(request)
                args=None
            elif action=='db_plan':
                db_plan.plan(request,request['organization_id'])
                args=None
            elif action in ('db_backup','db_restore'):
                cfg=native_db.sources()[job['source']]
                job['engine']=cfg['engine']
                job['days']=cfg.get('days',14)
                prior=None
                if action=='db_restore':
                    prior=next(j for j in jobs if j['action']=='db_backup' and j['state']=='ok'
                               and j.get('source')==job['source'] and j['snapshot']==snapshot
                               and j.get('engine')==cfg['engine'] and j['started']>time.time()-j.get('days',14)*86400)
                native_db.process(job,cfg,prior,replay=prior is not None,validator=validator)
                args=None
            elif action == 'backup':
                stamp, snapshot, size = subprocess.check_output([program], timeout=1800).decode().splitlines()[-1].split()
                if not re.fullmatch('[0-9a-f]{64}', snapshot):
                    raise ValueError('invalid receipt')
                job.update(snapshot=snapshot, stamp=stamp, size=int(size))
                args = [program, 'verify', stamp, snapshot]
            else:
                backup = next(x for x in jobs if x['action']=='backup' and x['state']=='ok' and x['snapshot']==snapshot)
                if backup.get('legacy'):
                    from legacy_restore import verify
                    job['size']=verify(snapshot)
                    args=None
                else:
                    args = [program, 'verify', backup['stamp'], snapshot, 'historical']
                    job['size'] = backup['size']
            if args:
                subprocess.run(args, timeout=1800, check=True)
            job['state'] = 'ok'
    except guard.Denied as exc:
        job['state']='blocked_'+str(exc)
    except Exception as exc:
        print(type(exc).__name__, flush=True)
        job['state'] = 'failed'
    if 'node' in job:
        job.update(duration_ms=round(1000*(time.monotonic()-start)),finished=int(time.time()))
    save(jobs)

def poll(jobs, org):
    # Move to a root-only location before inspection. Never follow links or open devices.
    claimed = Path('cloud-claim')
    if not claimed.exists():
        if not Path('ops/request.json').is_file():
            return
        try:
            os.rename('ops/request.json', str(claimed))
        except FileNotFoundError:
            return
    try:
        info = claimed.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096 or info.st_nlink != 1:
            return
        req = json.loads(claimed.read_text())
        if req.get('organization_id') != org or req.get('action') not in ('api_upgrade','backup','restore','db_backup','db_restore','db_plan','db_replay','db_stop','db_start','db_delete','db_renew'):
            return
        if not re.fullmatch('[0-9a-f]{32}',req.get('actor','')):
            return
        if req['action'] in ('db_backup','db_restore') and req.get('name') not in native_db.sources():
            return
        if req['action'] in ('backup','db_backup') and req.get('snapshot'):
            return
        if req['action'] in ('api_upgrade','restore','db_restore') and not re.fullmatch('[0-9a-f]{64}',req.get('snapshot','')):
            return
    finally:
        claimed.unlink()
    execute(jobs, req)

if __name__ == '__main__':
    import sys, fcntl
    os.umask(0o077)
    lock = open('cloud-jobs.lock','a')
    fcntl.flock(lock, fcntl.LOCK_EX)
    org = json.loads(Path('state').read_text())['org']
    jobs = json.loads(history.read_text())['jobs'] if history.exists() else []
    for job in jobs:
        if job['state']=='running':
            job['state']='interrupted'
    try:
        databases=native_db.sources()
    except (OSError,ValueError,KeyError,TypeError):
        databases={}
        print('Invalid database registry',flush=True)
    tmp=Path('database-catalog.tmp')
    tmp.write_text(json.dumps({k:dict(continuous=v.get("continuous",False),engine=v['engine'],database=v['database'],container=v['container'],user=v.get('user','backup'),version=v.get('version',0),hour=v.get('hour',4),days=v.get('days',14),scheduled=v.get('scheduled') is True) for k,v in databases.items()}))
    os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    tmp.replace('database-catalog.json')
    if 'timer' in sys.argv:
        execute(jobs, dict(action='backup',actor='timer'))
        failed=jobs[0]['state']!='ok'
        sys.exit(int(failed))
    latest=next((j for j in jobs if j['action']=='backup'),{})
    retry=(latest.get('actor')=='timer' and latest.get('state','').startswith('blocked_')
           and time.time()-latest['started']>=900)
    if Path('ops/request.json').exists() or Path('cloud-claim').exists():
        poll(jobs, org)
    elif retry:
        execute(jobs,dict(action='backup',actor='timer'))
    else:
        for name,cfg in databases.items():
            if db_plan.due(name,cfg,jobs,int(time.time())):
                execute(jobs,dict(action='db_backup',actor='timer',name=name))
                break
        else:
            # Manual work and scheduled backups always take priority.
            if Path('weekly-drills').is_file() and time.gmtime().tm_hour==20:
                import resilience
                task=resilience.due(jobs,databases,int(time.time()))
                if task:
                    execute(jobs,dict(task,organization_id=org))
    save(jobs)
