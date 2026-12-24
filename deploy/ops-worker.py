"""Single-organization dev operations worker. Run from the private installation directory."""
import hashlib
import shutil
import tarfile
import datetime
import concurrent.futures
import fcntl
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
import uuid

Path = pathlib.Path
root = Path('ops')
mongo = ['docker', 'exec', 'owndock-web-dev-mongodb']
restic = ['restic', '--limit-upload', '512', '--limit-download', '512']
tag = 'owndock-demo-auto'
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=kwargs.pop('timeout',900), stderr=subprocess.DEVNULL,
                          stdout=kwargs.pop('stdout', subprocess.PIPE), **kwargs).stdout


def query(js, database='owndock_demo'):
    return json.loads(run(mongo + ['mongosh', database, '--quiet', '--eval',
                                   'print(JSON.stringify(' + js + '))'],timeout=20))



engine = ['docker', 'exec', 'oddev-engine']
registries = ['oddev-reg', 'oddev-builtin-registry-1']


def disk_usage():
    def usage(cmd):
        try:
            line = run(cmd, timeout=6).decode().splitlines()[-1]
            return int(line.split()[-2].rstrip('%'))
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            return -1
    return {
        'Local disk': usage(['df','-Pk','.']),
        'BuildKit': usage(['docker','exec','oddev-kit','df','-Pk','/home/user/.local/share/buildkit']),
        'Docker': usage(engine+['df','-Pk','/var/lib/docker']),
        'Aliyun': usage(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                         '-o','ConnectTimeout=4','root@aliyun','df -Pk /srv/owndock-dr-demo']),
    }


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda:stream.read(1024*1024), b''):
        h.update(block)
    return h.hexdigest()


def capture(folder, org):
    from ha.recovery import consistent_database
    sources = {}
    for name in registries:
        sources[name+'.tar'] = ['docker','exec',name,'tar','-C','/var/lib/registry','-cf','-','.']
    if not re.fullmatch('[0-9a-f]{32}', org):
        raise ValueError('invalid organization')
    count = 0
    cloud = ['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
             '-o','ConnectTimeout=6','root@aliyun']
    for prefix, host in [('',engine), ('aliyun-',cloud)]:
        volumes = run(host+['docker','volume','ls','-q','--filter','label=net.owndock.resource=v1',
                            '--filter','label=net.owndock.organization_id='+org]).decode().splitlines()
        for name in volumes:
            if not re.fullmatch('od-[a-z0-9-]+', name):
                raise ValueError('unexpected volume name')
            sources[prefix+name+'.tar'] = host+['tar','-C','/var/lib/docker/volumes/'+name+'/_data','-cf','-','.']
            count += 1
    consistent_database(mongo[-1],'owndock_demo',folder)
    with (folder/'demo.archive.gz').open('rb') as archive:
        manifest = {'demo.archive.gz':digest(archive)}
    for name, command in sources.items():
        with (folder/name).open('w+b') as output:
            run(command,stdout=output)
            output.seek(0)
            manifest[name] = digest(output)
    (folder/'manifest.json').write_text(json.dumps(manifest))
    with tarfile.open(folder/'bundle.tar','w') as bundle:
        for name in ['manifest.json', *manifest]:
            bundle.add(folder/name,arcname=name)
    return count


def verify_bundle(bundle, archive):
    with tarfile.open(fileobj=bundle,mode='r:') as package:
        manifest = json.load(package.extractfile('manifest.json'))
        if not all(x in manifest for x in ['demo.archive.gz']+[r+'.tar' for r in registries]):
            raise ValueError('incomplete backup')
        for name, expected in manifest.items():
            member = package.getmember(name)
            if not member.isfile() or digest(package.extractfile(member)) != expected:
                raise ValueError('invalid backup digest')
            if name == 'demo.archive.gz':
                shutil.copyfileobj(package.extractfile(member), archive)
            else:
                with tarfile.open(fileobj=package.extractfile(member),mode='r:') as inner:
                    for item in inner:
                        if not item.isfile():
                            continue
                        if name in [r+'.tar' for r in registries] and '/blobs/sha256/' in item.name and item.name.endswith('/data'):
                            if digest(inner.extractfile(item)) != item.name.split('/')[-2]:
                                raise ValueError('registry blob mismatch')
        archive.seek(0)


def expired(rows):
    keep = set()
    dates = {}
    for index,(sid, stamp) in enumerate(sorted(rows,key=lambda x:x[1],reverse=True)):
        day = datetime.datetime.fromtimestamp(stamp,datetime.timezone.utc)
        for fmt,limit in [('%G-%V',4),('%Y-%m',3)]:
            buckets = dates.setdefault(fmt,set())
            bucket = day.strftime(fmt)
            if bucket not in buckets and len(buckets)<limit:
                buckets.add(bucket)
                keep.add(sid)
        if index<7:
            keep.add(sid)
    return [sid for sid,_ in rows if sid not in keep]


def retain():
    # Only locally recorded and successfully verified backups may displace older copies.
    rows = sql("""select b.snapshot,b.started from jobs b where b.action='backup' and b.state='ok'
        and exists(select 1 from jobs r where r.snapshot=b.snapshot and r.action='restore' and r.state='ok')""").fetchall()
    obsolete = expired(rows)
    if not obsolete:
        return
    remote = json.loads(run(restic+['snapshots','--json','--tag',tag]))
    allowed = {s['id'] for s in remote if s.get('tags')==[tag] and s['paths'] in (['/demo.archive.gz'],['/bundle.tar'])}
    if not {row[0] for row in rows}.issubset(allowed):
        raise ValueError('missing remote snapshots')
    for sid in obsolete:
        if sid in allowed and re.fullmatch('[a-f0-9]{64}',sid):
            run(restic+['forget',sid])
            sql("update jobs set state='expired' where action='backup' and snapshot=?", (sid,))
            conn.commit()
    # Do not prune shared repository packs owned by other backup jobs.


def backup(action, snapshot):
    org = json.loads(Path('state').read_text())['org']
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        if action == 'backup':
            if query('db.organizations.distinct("_id")') != [org]:
                raise ValueError('expected single organization')
            volumes = capture(folder,org)
            with (folder/'bundle.tar').open('rb') as bundle:
                lines = run(restic+['backup','--stdin','--stdin-filename','bundle.tar',
                                    '--tag',tag,'--json'],stdin=bundle)
                return json.loads(lines.splitlines()[-1])['snapshot_id'],bundle.tell(),volumes
        if action != 'restore' or not re.fullmatch('[a-f0-9]{64}',snapshot):
            raise ValueError()
        meta = json.loads(run(restic+['snapshots','--json',snapshot]))
        if len(meta)!=1 or meta[0]['id']!=snapshot or tag not in meta[0]['tags']:
            raise ValueError('unknown snapshot')
        archive = (folder/'database').open('w+b')
        with archive:
            if meta[0]['paths']==['/bundle.tar']:
                with (folder/'bundle.tar').open('w+b') as bundle:
                    run(restic+['dump',snapshot,'/bundle.tar'],stdout=bundle)
                    size = bundle.tell()
                    bundle.seek(0)
                    verify_bundle(bundle,archive)
            else:
                run(restic+['dump',snapshot,'/demo.archive.gz'],stdout=archive)
                size = archive.tell()
                archive.seek(0)
            return verify_database(archive,snapshot,size)


def verify_database(archive,snapshot,size):
    db = 'owndock_dr_' + uuid.uuid4().hex
    try:
        run(['docker', 'exec', '-i', mongo[-1], 'mongorestore', '--archive', '--gzip',
             '--nsInclude=owndock_demo.*', '--nsFrom=owndock_demo.*', '--nsTo=' + db + '.*',
             '--stopOnError'], stdin=archive)
        counts = query('["organizations","product_applications","builds","deployments"].map(c=>db[c].countDocuments())', db)
        if (counts[0] != 1 or not counts[1] or
                query('db.organizations.distinct("_id")', db) != [json.loads(Path('state').read_text())['org']]):
            raise ValueError()
        return snapshot, size, sum(counts)
    finally:
        query('db.dropDatabase()', db)


def send(message):
    request = urllib.request.Request(Path('feishu-demo.secret').read_text().strip(),
        json.dumps(dict(msg_type='text', content=dict(text='[OwnDock Demo] ' + message))).encode(),
        {'Content-Type': 'application/json'})
    with http.open(request, timeout=6) as response:
        if json.load(response).get('code') != 0:
            raise ValueError()


def notify(message):
    sql('insert into queue(message) values (?)', (message,))


def approvals(org, read_page=None):
    if not (root/'enable-approval-notifications').is_file():
        with conn:
            sql("delete from seen where id='approval_since'")
        return
    # Reconcile pending builds and decisions, independently of progress notifications.
    with conn:
        # A decision can occur between polls. Replay recent changes with overlap.
        now = int(time.time()*1000)
        sql("insert or ignore into seen values ('approval_since',?)",(str(now),))
        since = int(sql("select state from seen where id='approval_since'").fetchone()[0])
        after = ''
        while True:
            rows = read_page(after,since) if read_page else query("""db.builds.find({organization_id:%s,"configuration_snapshot.pipeline.approval":true,
                _id:{$gt:%s},$or:[{status:'queued',approved_by:{$exists:false}},
                {updated_at:{$gte:new Date(%d)}}]},
                {project_id:1,application_id:1,status:1,approved_by:1,"revision.ref":1,"revision.commit_sha":1})
                .sort({_id:1}).limit(200).toArray().map(b=>({...b,name:db.product_applications.findOne(
                {_id:b.application_id,project_id:b.project_id},{name:1})?.name}))""" % (json.dumps(org),json.dumps(after),since))
            for row in rows:
                after = row['_id']
                ident = 'approval:'+after
                state = 'approved' if row.get('approved_by') else ('pending' if row['status']=='queued' else 'closed')
                old = sql('select state from seen where id=?',(ident,)).fetchone()
                if old and old[0]==state:
                    continue
                sql('insert or replace into seen values (?,?)',(ident,state))
                label = dict(pending='等待审批',approved='已批准',closed='已取消')[state]
                link = '/projects/'+row['project_id']+'/builds/'+row['_id']
                revision = row['revision']
                notify("构建审批 · "+label+" · "+(row.get('name') or '应用')+" · "+revision['ref']+
                       " · "+revision['commit_sha'][:10]+"\n"+link)
            if len(rows)<200:
                break
        sql("update seen set state=? where id='approval_since'",(str(max(since,now-60000)),))


def pipeline():
    # Audit events survive short stages, worker restarts and a slow notifier.
    org = json.loads(Path('state').read_text())['org']
    if not re.fullmatch('[a-f0-9]{32}', org):
        raise ValueError('invalid organization')
    approvals(org)
    if (root/'disable-cicd-notifications').exists():
        # Resume at the current time on the first enabled poll.
        with conn:
            sql("delete from seen where id='audit_since'")
        online = query("""(()=>{
          const host=db.managed_hosts.findOne({organization_id:ORG,name:'aliyun-ops'});
          return !!host && host.status==='online' && Date.now()-host.last_seen_at<90000;
        })()""".replace('ORG',json.dumps(org)))
        with conn:
            observe('Agent · aliyun-ops', online)
        return
    with conn:
        sql("insert or ignore into seen values ('audit_since',?)", (str(int(time.time()*1000)),))
    start = int(sql("select state from seen where id='audit_since'").fetchone()[0])
    data = query("""(()=>{
      const org=ORG, host=db.managed_hosts.findOne({organization_id:org,name:'aliyun-ops'});
      const events=db.audit_events.find({organization_id:org,action:/^(build|deployment)[.]/,
        created_at:{$gte:new Date(START)}},{action:1,resource_id:1,created_at:1})
        .sort({created_at:1,_id:1}).limit(500).toArray();
      return {agent:!!host && host.status==='online' && Date.now()-host.last_seen_at<90000,
        rows:events.map(e=>{
          const c=e.action.startsWith('build.')?'builds':'deployments';
          const r=db[c].findOne({_id:e.resource_id,organization_id:org},{application_id:1,operation:1,status:1});
          const a=r && db.product_applications.findOne({_id:r.application_id},{name:1});
          return {...e,at:+e.created_at,name:a?.name,operation:r?.operation,status:r?.status}
        })};
    })()""".replace('ORG',json.dumps(org)).replace('START',str(start)))
    labels = dict(trigger_manual='手动触发', trigger_schedule='定时触发', trigger_webhook='Git 推送触发',
                  approved='已批准', trigger_token='令牌触发', checking_out='拉取代码', building='构建镜像',
                  pushing='推送镜像', image_pushed='镜像已推送', create='已创建',
                  create_automatic='自动部署已创建', approve='审批通过', reject='审批拒绝',
                  preparing='准备中', deploying='部署中', committing='切换流量', rollback='开始回滚',
                  succeeded='成功', failed='失败', canceled='已取消', cancel='请求取消')
    messages = {}
    with conn:
        observe('Agent · aliyun-ops', data['agent'])
        for event in data['rows']:
            if not sql("insert or ignore into seen values (?,?)", (event['_id'],'audit')).rowcount:
                continue
            kind, stage = event['action'].split('.',1)
            title = '构建' if kind=='build' else ('回滚' if event.get('operation')=='rollback' else '部署')
            key = f"{event.get('name') or '应用'} · {title} · {event['resource_id'][:8]}"
            value = labels.get(stage,stage)
            if stage.startswith('create') and event.get('status')=='pending_approval':
                value += '，等待审批'
            messages.setdefault(key,[]).append(value)
        if data['rows']:
            last = data['rows'][-1]['at']
            sql("update seen set state=? where id='audit_since'", (str(max(start,last-2000 if len(data['rows'])<500 else last)),))
        # The switch may also change during a query.
        if (root/'disable-cicd-notifications').exists():
            return
        for key, stages in messages.items():
            notify(key + ' · ' + ' → '.join(stages))


def probe(port, path):
    try:
        with http.open(f'http://127.0.0.1:{port}/{path}', timeout=2) as response:
            return response.status == 200
    except urllib.error.HTTPError as error:
        return port == 15099 and error.code == 401
    except OSError:
        return False


def observe(name, ok):
    before = sql('select failures from probes where name=?', (name,)).fetchone()
    count = before[0] if before else 0
    if ok and count >= 3:
        notify(name + ' 已恢复')
    elif not ok and count == 2:
        notify(name + ' 连续三次检查失败')
    sql('insert or replace into probes values (?,?)', (name, 0 if ok else count+1))


def next_backup():
    row = sql("select started,state from jobs where action='backup' order by started desc limit 1").fetchone()
    if not row:
        return 0
    return row[0] + (3600 if row[1] in ('failed','interrupted') else 86400)


def run_placement():
    # An absent policy leaves the placement listener and SSH tunnel closed.
    import placement
    while True:
        try:
            placement.serve(root)
        except Exception as exc:
            print("placement", type(exc).__name__)
        time.sleep(15)


def pair_health(host, destination):
    status_file = 'backup.status' if destination else 'stage.status'
    cmd = 'cd /var/lib/owndock-pair && cat status.json && echo && cut -d" " -f1 '+status_file
    if not re.fullmatch('[a-zA-Z0-9.-]+',host):
        raise ValueError('invalid node alias')
    try:
        lines = run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=4',
                     'root@'+host,cmd],timeout=8).splitlines()
        data = json.loads(lines[0])
        fresh = -10 <= time.time()-data['Updated'] < 30
        return (fresh and bool(data['Local']), fresh and bool(data['Peer']),
                -300 <= time.time()-int(lines[1]) < 93600)
    except (IndexError, ValueError, KeyError, OSError, TypeError, subprocess.SubprocessError):
        return False,False,False


def loop():
    pair_config = root/'pair-nodes.json'
    pair = json.loads(pair_config.read_text()) if pair_config.exists() else []
    checks = {}
    probes = {}
    pair_due = 0
    pair_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = None
    archive = None
    archive_due = 0
    archive_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    claimed=root/'backup-running.json'
    if claimed.exists():
        claimed.rename(root/('interrupted-'+uuid.uuid4().hex+'.json'))
    sql("update jobs set state='interrupted' where state='running'")
    while True:
        now = int(time.time())
        if future and future.done():
            try:
                sid, size, records = future.result()
                sql("update jobs set state='ok',snapshot=?,size=?,records=? where state='running'", (sid,size,records))
            except Exception as error:
                print('backup', type(error).__name__)
                sql("update jobs set state='failed' where state='running'")
                notify('异地备份或恢复验证失败，请检查备份中心')
            conn.commit()
            if job['action']=='restore' and future.exception() is None:
                try:
                    retain()
                except Exception as error:
                    print('retention',type(error).__name__)
                    notify('备份保留策略执行失败')
            future = None
        request = root/'request.json'
        automatic = sql("""select snapshot from jobs b where action='backup' and state='ok'
            and started>? and not exists
            (select 1 from jobs r where r.action='restore' and r.snapshot=b.snapshot)
            order by started desc limit 1""", (now-86400,)).fetchone()
        if not future and (request.exists() or now >= next_backup() or automatic):
            if request.exists():
                try:
                    request.rename(claimed)
                except FileNotFoundError:
                    continue
                job = json.loads(claimed.read_text())
            elif now >= next_backup():
                job = dict(action='backup',actor='timer')
            else:
                job = dict(action='restore',actor='timer',snapshot=automatic[0])
            sid = job.get('snapshot','')
            if sid and not sql("select 1 from jobs where action='backup' and state='ok' and snapshot=?", (sid,)).fetchone():
                raise ValueError('unknown snapshot')
            sql("insert into jobs values (?,?,?,?,'running',0,0)", (now,job['actor'],job['action'],sid))
            conn.commit()
            if job['actor'] != 'timer':
                claimed.unlink()
            future = pool.submit(backup, job['action'], sid)
        try:
            pipeline()
            observe('MongoDB', True)
        except Exception as error:
            print('pipeline',type(error).__name__)
            observe('MongoDB', False)
        if archive and archive.done():
            try:
                archive.result()
                archive_due = time.time()+86400
                observe('审计归档',True)
            except Exception as error:
                print('audit archive',type(error).__name__)
                archive_due = time.time()+900
                observe('审计归档',False)
            archive = None
        if archive is None and not future and time.time()>=archive_due and (root/'enable-audit-archive').is_file():
            import audit_archive
            org = json.loads(Path('state').read_text())['org']
            report = root/'audit-archive'/hashlib.sha256(org.encode()).hexdigest()/'status.json'
            if report.exists():
                try:
                    archive_due = json.loads(report.read_text())['verified']+86400
                except (ValueError, KeyError, TypeError):
                    archive_due = 0
            if time.time()>=archive_due:
                archive = archive_pool.submit(audit_archive.write_archive,root,org,query,restic,run)
        if pair and now >= pair_due:
            for idx, host in enumerate(pair):
                if host in checks and checks[host].done():
                    values = checks[host].result()
                    for key, ok in zip(('replica','link','backup' if idx else 'stage'),values):
                        probes['pair/'+key+'/'+host] = 0 if ok else 3
                checks[host] = pair_pool.submit(pair_health,host,idx)
            pair_due = now + 25
        disks = disk_usage()
        for name, percent in disks.items():
            observe('Disk · '+name+' ≥ 85% 或无法读取', 0 <= percent < 85)
        worker = subprocess.run(['launchctl','list','local.owndock.worker'],capture_output=True)
        observe('Build Worker', b'"PID" =' in worker.stdout)
        for name, port, path in [('API',18000,'readyz'),('Prometheus',9090,'-/ready'),
                                 ('Loki',3100,'ready'),('Registry',15099,'v2/')]:
            observe(name, probe(port,path))
        conn.commit()
        for ident,message in sql('select rowid,message from queue order by rowid limit 6').fetchall():
            if message.startswith('构建审批 · ') and not (root/'enable-approval-notifications').exists():
                with conn:
                    sql('delete from queue where rowid=?',(ident,))
                continue
            if (root/'disable-cicd-notifications').exists() and re.search(r' · (构建|部署|回滚) · [0-9a-f]{8} ',message):
                with conn:
                    sql('delete from queue where rowid=?',(ident,))
                continue
            try:
                send(message)
            except Exception as error:
                print('delivery',type(error).__name__)
                break
            with conn:
                sql('insert into sent values (?,?)',(int(time.time()),message))
                sql('delete from queue where rowid=?',(ident,))
            time.sleep(0.5)
        status = dict(disks=disks,updated=int(time.time()),next_backup=next_backup(),
                      probes={**dict(sql('select * from probes').fetchall()), **probes},
                      pending=sql('select count(*) from queue').fetchone()[0],
                      delivered=sql('select count(*) from sent').fetchone()[0],
                      jobs=[dict(row) for row in sql('select * from jobs order by started desc limit 50')])
        (root/'status.tmp').write_text(json.dumps(status))
        os.replace(root/'status.tmp',root/'status.json')
        time.sleep(6)


if __name__ == '__main__':
    os.umask(0o077)
    root.mkdir(exist_ok=True)
    lock = (root/'lock').open('w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    conn = sqlite3.connect(root/'worker.db')
    conn.row_factory = sqlite3.Row
    sql = conn.execute
    conn.executescript("""
    create table if not exists jobs(started integer, actor text, action text,snapshot text,state text,size integer,records integer);
    create table if not exists seen(id text primary key,state text);
    create table if not exists probes(name text primary key,failures integer);
    create table if not exists queue(message text);
    create table if not exists sent(delivered integer,message text);
    """)
    if (root/"migration-plan.json").is_file():
        import threading
        from ha import jobs
        threading.Thread(target=jobs.serve,args=(root,),daemon=True).start()
    if (root/"capacity.json").is_file():
        import threading
        import capacity
        threading.Thread(target=capacity.serve,args=(root,query),daemon=True).start()
    if (root/"ci-routes.json").is_file():
        import threading
        import ci_routes
        for rule in json.loads((root/"ci-routes.json").read_text()):
            threading.Thread(target=ci_routes.serve,args=(query,rule),daemon=True).start()
    if (root/"placement.json").is_file():
        import threading
        threading.Thread(target=run_placement,daemon=True).start()
    loop()
