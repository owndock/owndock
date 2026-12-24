"""The root worker only enrolls explicitly opted-in containers."""
import json, os, re, time
import native_db as db

def plan(request,org):
    name=request['name']
    raw=request['plan']
    if not re.fullmatch('[a-z][a-z0-9-]{0,47}',name):
        raise ValueError('bad alias')
    cfg={k:raw[k] for k in ('container','database','engine','user','hour','days','scheduled')}
    if (type(cfg['hour'])!=int or not 0<=cfg['hour']<=23 or type(cfg['days'])!=int
        or not 1<=cfg['days']<=90 or type(cfg['scheduled'])!=bool):
        raise ValueError('bad schedule')
    cfg['continuous']=raw.get('continuous') is True
    entries=db.sources()
    old=entries.get(name,{})
    if raw.get('version')!=old.get('version',0):
        raise ValueError('stale plan')
    if old and any(old.get(k,'backup')!=cfg[k] for k in ('container','database','engine','user')):
        raise ValueError('immutable source')
    cfg['version']=old.get('version',0)+1
    entries[name]=cfg
    db.validate_sources(entries)
    if not old:
        obj=json.loads(db.docker('inspect','--type','container',cfg['container']))[0]
        labels=obj['Config'].get('Labels') or {}
        if (obj['Name']!='/'+cfg['container'] or not obj['State']['Running'] or
            labels.get('net.owndock.organization_id')!=org or
            labels.get('net.owndock.database')!=cfg['engine']+'/'+cfg['database']+'/'+cfg['user']):
            raise ValueError('not enrolled')
        cfg['managed']=True
    elif old.get('managed'):
        cfg['managed']=True
    tmp=db.CONFIG.with_suffix('.new')
    tmp.write_text(json.dumps(entries))
    tmp.chmod(0o600)
    tmp.replace(db.CONFIG)

def due(name,cfg,jobs,now):
    if not cfg.get('scheduled'):return False
    start=now//86400*86400+cfg.get('hour',4)*3600
    return now>=start and not any(j.get('source')==name and j['action']=='db_backup' and
        j['actor']=='timer' and j['started']>=start and (not j.get('state','').startswith('blocked_') or now-j['started']<900) for j in jobs)
