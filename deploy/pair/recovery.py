"""Root-owned rolling PITR windows and disposable network-isolated databases."""
import fcntl,grp,json,os,re,shutil,tempfile,time,uuid
from pathlib import Path
import native_db as db
import pitr,segments,guard,dispatch

ROOT=Path('recovery-data')
INDEX=ROOT/'index.json'
TTL=86400

def write(path,value,public=False):
    tmp=path.with_suffix('.next')
    tmp.write_text(json.dumps(value))
    if public:
        os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
        tmp.chmod(0o640)
    tmp.replace(path)

def load():
    return json.loads(INDEX.read_text()) if INDEX.exists() else dict(windows=[],instances=[],errors={})

def save(data):
    write(INDEX,data)
    windows=[{k:v for k,v in w.items() if k not in ('pin','published','sent','parts','days')} for w in data['windows']]
    for public,private in zip(windows,data['windows']):
        if private.get('parts'):
            public['state']='synced' if private.get('sent')==private['parts'] and private.get('published')==private.get('pin') and private.get('pin') else 'pending'
    write(Path('recovery-status.json'),dict(renewable=True,retention_days=[1,7,14,30],windows=windows,errors=data['errors'],
        instances=[{k:v for k,v in row.items() if k not in ('cid','renew_pending')} for row in data['instances']]),True)

def source(name,cfg):
    obj=json.loads(db.docker('inspect','--type','container',cfg['container']))[0]
    labels=obj['Config'].get('Labels') or {}
    if (obj['Name']!='/'+cfg['container'] or not obj['State']['Running'] or
        labels.get('net.owndock.organization_id')!=json.loads(Path('state').read_text())['org'] or
        labels.get('net.owndock.database')!=cfg['engine']+'/'+cfg['database']+'/'+cfg['user']):
        raise ValueError('unapproved source')
    return obj

def rotate(data,name,cfg,now):
    obj=source(name,cfg)
    folder=ROOT/name
    folder.mkdir(exist_ok=True)
    current=folder/'active'
    if cfg['engine']=='postgres':
        # A checkpoint during the next pg_basebackup must not recycle this window.
        if int(pitr.pg(obj['Id'],"select pg_size_bytes(current_setting('wal_keep_size'))"))<67108864:
            raise ValueError('set wal_keep_size to at least 64MB before enrollment')
    old=json.loads(current.read_text()) if current.exists() else None
    if old and old['source']!=obj['Id']:raise ValueError('source changed')
    if old:
        # A crash between index and cursor updates must never overwrite a sealed segment.
        sealed=next((w for w in data['windows'] if w['id']==old['base']),None)
        if sealed and sealed.get('parts',0)>old.get('parts',0):
            last=json.loads((folder/old['base']/('%04d'%sealed['parts'])/'window.json').read_text())
            if last['base']!=old['base'] or last['end']!=sealed['end']:raise ValueError('cursor mismatch')
            old.update(parts=sealed['parts'],end=sealed['end'])
            for field in ('next_wal','next_anchor','next_file'):
                if field in last:old[field]=last[field]
            write(current,old)
    if old and now-old.get('end',old['start'])<300:return
    if shutil.disk_usage(str(folder)).free<2*1024**3:raise ValueError('space low')
    new=None
    try:
        if not old or now-old['start']>=86400:
            key=uuid.uuid4().hex
            new=folder/key
            info=pitr.begin(obj['Id'],cfg['engine'],cfg['database'],new)
            info.update(image=obj['Image'],base=key)
            if old and info['start']>int(time.time()):time.sleep(1.1)
        if old:
            key=old['base']
            root=folder/key
            if not (root/'baseline').exists():
                old['files']={f.name:db.digest(f) for f in root.glob('base.*')}
                write(root/'baseline',old)
            done=segments.append(root,old)
            row=next((w for w in data['windows'] if w['id']==key),None)
            if row is None:
                row=dict(id=key,source=name,engine=old['engine'],start=old['start'],days=cfg.get('days',14))
                data['windows'].insert(0,row)
            row.update(end=done['end'],parts=done['parts'],expires=done['end']+row.get('days',cfg.get('days',14))*86400)
            if new is None:info=done
            elif done['end']<info['start']:raise ValueError('window gap')
            write(INDEX,data)
        write(current,info)
    finally:
        if new and new.exists() and (not current.exists() or json.loads(current.read_text())['base']!=new.name):
            shutil.rmtree(str(new))

def inspect(row):
    if row.get('node')=='peer':
        if row.get('renew_pending'):
            result=dispatch.instance('deadline',row['id'])
            if isinstance(result,tuple):
                state,expiry=result
                if expiry not in (row['expires'],row['renew_pending']):raise ValueError('deadline mismatch')
                row['expires']=expiry
                del row['renew_pending']
                return state
            if result=='missing':return result
            raise ValueError('unconfirmed')
        return dispatch.instance('inspect',row['id'])
    obj=json.loads(db.docker('inspect','--type','container',row['cid']))[0]
    if (obj['Id']!=row['cid'] or obj['HostConfig']['NetworkMode']!='none' or
        obj['Config']['Labels'].get('net.owndock.recovery')!=row['id']):
        raise ValueError('not an isolated instance')
    return obj['State']['Status']

def manage(data,req):
    now=int(time.time())
    name,ident=req['name'],req['snapshot']
    if not re.fullmatch('[a-z][a-z0-9-]{0,47}',name) or not re.fullmatch('[a-f0-9]{32}',ident):
        raise ValueError('invalid recovery reference')
    if req['action']=='db_replay':
        row=next(x for x in data['windows'] if x['id']==ident and x['source']==name and x['expires']>now)
        target=req['target']
        if type(target)!=int or not row['start']<=target<=row['end']:raise ValueError('invalid target')
        if len(data['instances'])>=3:raise ValueError('instance limit')
        root=ROOT/name/ident
        info=json.loads((root/('baseline' if row.get('parts') else 'window.json')).read_text())
        if info['engine']!=row['engine']:raise ValueError('wrong engine')
        key=uuid.uuid4().hex
        days=req.get('retention_days',0)
        if type(days)!=int:raise ValueError('retention')
        if days==0:days=1
        if type(days)!=int or days not in (1,7,14,30):raise ValueError('retention')
        expires=now+days*TTL
        def ready(cid):
            instance=dict(id=key,cid=cid,source=name,engine=row['engine'],target=target,expires=expires,state='running',node='control')
            if inspect(instance)!='running':raise ValueError('instance stopped')
            data['instances'].append(instance)
            write(INDEX,data)
        def restore(path):
            if req.get('node')!='peer':
                return pitr.replay(path,target,info['image'],ready,key)
            # Persist identity before submitting. After transport failure reconcile by ID only.
            instance=dict(id=key,source=name,engine=row['engine'],target=target,expires=expires,node='peer',state='creating')
            data['instances'].append(instance)
            save(data)
            try:
                state=dispatch.instance('create',key,path,target,expires)
                if state!='running':raise ValueError('not ready')
                instance['state']=state
            except guard.Denied:
                data['instances'].remove(instance)
                save(data)
                raise
            except Exception:
                instance['state']='unknown'
                save(data)
                raise
        if row.get('parts'):
            with tempfile.TemporaryDirectory(dir=str(ROOT)) as tmp:
                segments.assemble(root,row['parts'],Path(tmp))
                restore(Path(tmp))
        else:restore(root)
        return key
    row=next(x for x in data['instances'] if x['id']==ident and x['source']==name)
    if req['action']=='db_renew':
        days=req.get('retention_days')
        if (type(days)!=int or days not in (1,7,14,30) or row['expires']<=now
            or row['expires']!=req.get('target') or row['state'] not in ('running','exited')):
            raise ValueError('invalid renewal')
        deadline=row['expires']+days*TTL
        if row.get('node')=='peer':
            row['renew_pending']=deadline
            row['state']='unknown'
            save(data)
            row['state']=dispatch.instance('renew',ident,target=row['expires'],expires=deadline)
            del row['renew_pending']
            if row['state'] not in ('running','exited'):raise ValueError('renewal failed')
        elif inspect(row) not in ('running','exited'):raise ValueError('not ready')
        row['expires']=deadline
        return ident
    if row.get('node')=='peer':
        op={'db_stop':'stop','db_start':'start','db_delete':'delete'}[req['action']]
        if op=='start' and row['expires']<=now:raise ValueError('expired')
        state=dispatch.instance(op,ident)
        if state!={'start':'running','stop':'exited','delete':'missing'}[op]:raise ValueError('transition')
        if op=='delete':data['instances'].remove(row)
        else:row['state']=state
        return ident
    state=inspect(row)
    if req['action']=='db_delete':
        db.docker('rm','-fv',row['cid'])
        data['instances'].remove(row)
    elif req['action']=='db_stop' and state=='running':
        db.docker('stop',row['cid'])
        row['state']='exited'
    elif req['action']=='db_start' and state=='exited' and row['expires']>now:
        db.docker('start',row['cid'])
        if row['engine']=='postgres':
            db.docker('exec','-u','postgres',row['cid'],'pg_ctl','-D','/var/lib/postgresql/data','-l','/tmp/pg.log','-w','start')
        row['state']=inspect(row)
    else:raise ValueError('invalid transition')
    return ident

def tick(data):
    now=int(time.time())
    for row in list(data['instances']):
        try:
            row['state']=inspect(row)
            if row['state']=='missing':
                data['instances'].remove(row)
            elif row['expires']<=now:
                manage(data,dict(name=row['source'],snapshot=row['id'],action='db_delete'))
        except Exception:row['state']='unknown'
    for row in list(data['windows']):
        if row['expires']<=now:
            window=ROOT/row['source']/row['id']
            active=window.parent/'active'
            if active.exists() and json.loads(active.read_text())['base']==row['id']:
                active.unlink()
            if window.exists():shutil.rmtree(str(window))
            data['windows'].remove(row)
    for name,cfg in db.sources().items():
        try:
            if cfg.get('continuous'):
                with guard.admit('archive'):rotate(data,name,cfg,now)
            else:
                # Only discard the unfinished base of an explicitly disabled plan.
                active=ROOT/name/'active'
                if active.exists():
                    key=json.loads(active.read_text())['base']
                    if not re.fullmatch('[a-f0-9]{32}',key):
                        raise ValueError('invalid working base')
                    base=active.parent/key
                    if base.exists() and not any(w['id']==key for w in data['windows']):shutil.rmtree(str(base))
                    active.unlink()
            for row in data['windows']:
                if row['source']==name and row.get('parts') and (row.get('sent')!=row['parts'] or not row.get('published') or row['published']!=row.get('pin')):
                    with guard.admit('archive'):segments.sync(ROOT/name/row['id'],row,lambda:write(INDEX,data))
            data['errors'].pop(name,None)
        except guard.Denied as exc:
            if str(exc)!='busy':data['errors'].setdefault(name,now)
        except Exception as exc:
            data['errors'].setdefault(name,now)
            print(name,type(exc).__name__,flush=True)

def perform(req=None):
    ROOT.mkdir(mode=0o700,exist_ok=True)
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        data=load()
        result=manage(data,req) if req else tick(data)
        save(data)
        return result

if __name__=='__main__':
    os.umask(0o077)
    perform()
