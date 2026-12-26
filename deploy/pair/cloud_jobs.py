"""Single writer for encrypted control backups. Never restore over live data."""
import native_db, db_plan, guard
import json, os, re, stat, subprocess, time, grp
from pathlib import Path

history = Path('cloud-jobs.json')
program = '/usr/local/bin/od-control-backup'

def sync_directory(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def save(jobs):
    tmp = history.with_suffix('.tmp')
    tmp.write_text(json.dumps({'jobs': jobs}))
    os.chown(str(tmp), -1, grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    with tmp.open('rb') as stream:
        os.fsync(stream.fileno())
    tmp.replace(history)
    sync_directory(history.parent)

def execute(jobs, request, claimed=None):
    action = request['action']
    snapshot = request.get('snapshot', '')
    job = dict(action=action, snapshot=snapshot, started=int(time.time()), state='running',
               actor=request['actor'], size=0, records=0)
    if action.startswith('db_'):
        job['source']=request['name']
    start=time.monotonic()
    if action in ('db_restore','db_replay','restore'):
        job['node']='control'
    if claimed is not None:
        job['request_id'] = request['id']
    jobs.insert(0, job)
    try:
        save(jobs)
    except Exception:
        jobs.pop(0)
        raise
    # The roll script requires the claim to be gone before starting.
    # A crash from here onward is ambiguous. Never replay a started job.
    if claimed is not None:
        claimed.unlink()
        sync_directory(claimed.parent)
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
            sync_directory(claimed.parent)
            sync_directory(Path('ops'))
        except FileNotFoundError:
            return
    info = claimed.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
        claimed.unlink()
        return
    if info.st_nlink != 1:
        # API publishes by hard link, then removes the temporary name.
        # Return the claim to the next poll while publication completes.
        if time.time() - info.st_ctime > 60:
            claimed.unlink()
        return
    try:
        req = json.loads(claimed.read_text())
    except (ValueError, UnicodeError):
        claimed.unlink()
        return
    if not valid_request(req, org):
        claimed.unlink()
        return
    if any(job.get('request_id') == req['id'] for job in jobs):
        claimed.unlink()
        return
    execute(jobs, req, claimed=claimed)

def valid_request(req, org):
    if not isinstance(req, dict):
        return False
    if not all(isinstance(req.get(k, ''), str) for k in ('id','actor','action','snapshot','name')):
        return False
    if not re.fullmatch('[0-9a-f]{32}', req.get('id','')):
        return False
    if req.get('action','').startswith('db_') and not req.get('name'):
        return False
    if req.get('organization_id') != org or req.get('action') not in ('api_upgrade','backup','restore','db_backup','db_restore','db_plan','db_replay','db_stop','db_start','db_delete','db_renew'):
        return False
    if not re.fullmatch('[0-9a-f]{32}',req.get('actor','')):
        return False
    if req['action'] in ('db_backup','db_restore') and req.get('name') not in native_db.sources():
        return False
    if req['action'] in ('backup','db_backup') and req.get('snapshot'):
        return False
    if req['action'] in ('api_upgrade','restore','db_restore') and not re.fullmatch('[0-9a-f]{64}',req.get('snapshot','')):
        return False
    return True

def recover_interrupted(jobs):
    changed = False
    for job in jobs:
        if job['state'] == 'running':
            job['state'] = 'interrupted'
            changed = True
    if changed:
        save(jobs)

def publish_catalog(catalog):
    target=Path('database-catalog.json')
    try:
        if target.read_text()==catalog:return
    except FileNotFoundError:pass
    tmp=target.with_suffix('.tmp')
    tmp.write_text(catalog)
    os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    tmp.replace(target)

if __name__ == '__main__':
    import sys, fcntl
    os.umask(0o077)
    lock = open('cloud-jobs.lock','a')
    fcntl.flock(lock, fcntl.LOCK_EX)
    org = json.loads(Path('state').read_text())['org']
    jobs = json.loads(history.read_text())['jobs'] if history.exists() else []
    recover_interrupted(jobs)
    try:
        databases=native_db.sources()
    except (OSError,ValueError,KeyError,TypeError):
        databases={}
        print('Invalid database registry',flush=True)
    catalog=json.dumps({k:dict(continuous=v.get("continuous",False),engine=v['engine'],database=v['database'],container=v['container'],user=v.get('user','backup'),version=v.get('version',0),hour=v.get('hour',4),days=v.get('days',14),scheduled=v.get('scheduled') is True) for k,v in databases.items()})
    publish_catalog(catalog)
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
        # The service takes cloud-jobs.lock itself. Never wait for it here.
        subprocess.run(['systemctl','start','--no-block','od-control-backup.service'],
                       timeout=10,check=True)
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
