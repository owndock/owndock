"""Optional loopback TCP routes for explicitly approved CI applications."""
import concurrent.futures
import hashlib
import pathlib
import json
import re
import selectors
import shlex
import socketserver
import subprocess
import threading
import time

from placement import SSH, atomic

FIELDS = ('organization_id', 'project_id', 'application_id', 'environment_id')
IDENT = re.compile('[a-f0-9]{32}')


def resolve(query, rule):
    scope = {k: rule[k] for k in FIELDS}
    targets = [rule['local'], rule['aliyun']]
    if not all(IDENT.fullmatch(s) for s in [*scope.values(), *targets]) or targets[0] == targets[1]:
        raise ValueError('invalid deployment scope')
    return query("""(()=>{
      const scope=%s, targets=%s;
      const {organization_id,project_id,application_id,environment_id}=scope;
      const result=[];
      for(const runtime_target_id of targets){
        const d=db.deployments.find({...scope,runtime_target_id,status:'succeeded'})
          .sort({cutover_sequence:-1}).limit(1).toArray()[0];
        if(!d)return [];
        const rel=db.releases.findOne({_id:d.release_id,project_id,application_id});
        if(!rel)return [];
        const source=d.operation==='rollback' ? db.deployments.findOne({...scope,runtime_target_id,
          status:'succeeded',release_id:d.release_id,operation:'deploy',trigger_source:'automatic'}):d;
        if(!source || source.trigger_source!=='automatic')return [];
        const b=db.builds.findOne({organization_id,project_id,application_id,
          _id:source.source_build_id,status:'succeeded',image_digest:rel.image_digest});
        if(!b || !targets.every(t=>b.configuration_snapshot.automatic_deployments.some(r=>
          r.environment_id===environment_id && r.runtime_target_id===t)))return [];
        const port=rel.runtime_spec.ports.find(p=>p.protocol==='tcp' && p.name==='http');
        if(!port)return [];
        const host=db.runtime_targets.findOne({_id:runtime_target_id,project_id,connection_mode:'agent'});
        if(!host)return [];
        const pending=db.deployments.findOne({...scope,runtime_target_id,
          cutover_sequence:{$gt:d.cutover_sequence},status:{$in:['preparing','deploying','committing']}});
        result.push({port:port.container_port,image:rel.image_digest,ready:host.status==='ready'&&!pending,
          migrating:!!pending,stateless:!d.bindings?.volumes?.length&&!d.bindings?.networks?.length&&
          !rel.runtime_spec.environment_keys?.length,labels:{...scope,deployment_id:d._id,
          release_id:d.release_id,managed_host_id:host.managed_host_id,runtime_target_id}});
      }
      if(result[0].labels.managed_host_id===result[1].labels.managed_host_id)return [];
      if(result[0].labels.release_id!==result[1].labels.release_id){
        // Allow only an explicitly chained rolling transition.
        const chain=db.deployments.findOne({...scope,after_id:{$in:result.map(r=>r.labels.deployment_id)},
          status:{$in:['queued','preparing','deploying','committing','failed','canceled']}});
        if(!chain)return [];
        for(const r of result){
          r.migrating=true;
          if(r.labels.deployment_id===chain.after_id && ['failed','canceled'].includes(chain.status))r.ready=false;
        }
      }
      return result
    })()""" % (json.dumps(scope), json.dumps(targets)))


def endpoint(i, spec):
    # Only read the namespace of the exact deployment, never a user-supplied address.
    args = ['docker','ps','--no-trunc','--format','{{.ID}}']
    for key, value in spec['labels'].items():
        if not IDENT.fullmatch(value):
            raise ValueError('invalid label')
        args.extend(['--filter','label=net.owndock.'+key+'='+value])
    if spec.get('standby'):
        args=['docker','ps','--no-trunc','--format','{{.ID}}','--filter','label='+COPY+'='+spec['standby']]
    def output(argv):
        return execute(i,argv)
    cid = output(args)
    if not re.fullmatch('[a-f0-9]{64}',cid):
        return None
    line = output(['docker','inspect','--format',
        '{{.Config.Image}} {{.NetworkSettings.SandboxKey}} {{.HostConfig.NetworkMode}}',cid])
    image, ns, mode = line.split()
    if (image != spec['image'] or not re.fullmatch('/var/run/docker/netns/[a-f0-9]{12}',ns)
        or mode == 'host' or mode.startswith('container:') or not 1 <= spec['port'] <= 65535):
        return None
    port = str(spec['port'])
    tool = ['/usr/local/bin/owndock-ci-stream' if i else '/od-ci-stream','--ready',port]
    return command(i,['nsenter','--net='+ns,*tool])


COPY='net.owndock.ci-standby'
NODES=('local','aliyun')


def command(i,argv):
    if i:
        return SSH+['root@aliyun',' '.join(shlex.quote(a) for a in argv)]
    return ['docker','exec','-i','oddev-engine',*argv]


def execute(i,argv):
    return subprocess.check_output(command(i,argv),stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=10,text=True).strip()


def connected(proc):
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        return bool(sel.select(6)) and proc.stdout.read(1)==b'\x01'


def probe(cmd,path):
    if not cmd or not re.fullmatch('/[a-zA-Z0-9_./-]*',path):
        return False
    data=('GET '+path+' HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode()
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
        try:
            if not connected(proc):
                return False
            proc.stdin.write(data)
            proc.stdin.flush()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                if not sel.select(4):
                    return False
                return bool(re.match(rb'HTTP/1\.[01] 2[0-9]{2} ',proc.stdout.read1(128)))
        finally:
            proc.kill()


def checked(i,spec,path):
    try:
        cmd=endpoint(i,spec) if spec['ready'] else None
        if probe(cmd,path):
            return cmd
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    return None


def standby(i,key,spec,path):
    # Only allow explicitly opted-in, stateless, image-default services.
    name='od-standby-'+key
    cid=execute(i,['docker','ps','-a','--no-trunc','--filter','label='+COPY+'='+key,'--format','{{.ID}}'])
    if cid:
        if not re.fullmatch('[a-f0-9]{64}',cid):
            return None
        if spec:
            existing=checked(i,dict(spec,standby=key),path)
            if existing:
                return existing
        execute(i,['docker','rm','-f',cid])
    if not spec or not spec['stateless']:
        return None
    dep=spec['labels']['deployment_id']
    cid=execute(i,['docker','ps','--no-trunc','--filter','label=net.owndock.deployment_id='+dep,'--format','{{.ID}}'])
    if not re.fullmatch('[a-f0-9]{64}',cid):
        return None
    live=json.loads(execute(i,['docker','inspect',cid]))[0]
    image=json.loads(execute(i,['docker','image','inspect',live['Image']]))[0]
    c=live['Config']
    if (live['Mounts'] or live['HostConfig']['NetworkMode']!='bridge' or
        live['HostConfig']['PortBindings'] or c['Image']!=spec['image'] or
        any((c.get(k) or None)!=(image['Config'].get(k) or None) for k in ('Cmd','Entrypoint','User','WorkingDir')) or
        any(e.split('=',1)[0] not in ('PATH','OTEL_RESOURCE_ATTRIBUTES') for e in c.get('Env') or [])):
        return None
    execute(i,['docker','run','--pull=never','-d','--name',name,'--label',COPY+'='+key,
        '--cap-drop=ALL','--security-opt=no-new-privileges','--memory=64m','--cpus=0.1',
        '--pids-limit=64','--network=bridge',spec['image']])
    time.sleep(.4)
    return checked(i,dict(spec,standby=key),path)


class Pool:
    def __init__(self):
        self.lock=threading.Lock()
        self.routes=[]
        self.expiry=0
        self.score={}

    def update(self,routes):
        with self.lock:
            self.routes=routes
            self.expiry=time.monotonic()+20
            self.score={n:self.score.get(n,0) for n,_,_ in routes}

    def pick(self):
        with self.lock:
            if not self.routes or time.monotonic()>=self.expiry:
                return None
            for n,_,w in self.routes:
                self.score[n]+=w
            n,cmd,_=max(self.routes,key=lambda r:self.score[r[0]])
            self.score[n]-=sum(r[2] for r in self.routes)
            return [(n,cmd)]+[(k,c) for k,c,_ in self.routes if k!=n]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        choice=self.server.pool.pick()
        if not choice or not self.server.slots.acquire(False):
            return
        try:
            for node,cmd in choice:
                with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL) as proc:
                    try:
                        if not connected(proc):
                            continue
                        # Never replay request bytes once forwarded.
                        self.forward(node,proc)
                        return
                    finally:
                        proc.terminate()
        except OSError:
            pass
        finally:
            self.server.slots.release()

    def forward(self,node,proc):
        with selectors.DefaultSelector() as sel:
            self.request.settimeout(15)
            sel.register(self.request,selectors.EVENT_READ)
            sel.register(proc.stdout,selectors.EVENT_READ)
            deadline = time.monotonic()+120
            while time.monotonic()<deadline:
                events=sel.select(15)
                if not events:
                    return
                for key,_ in events:
                    if key.fileobj is self.request:
                        data=self.request.recv(65536)
                        if not data:
                            return
                        proc.stdin.write(data)
                        proc.stdin.flush()
                    else:
                        data=proc.stdout.read1(65536)
                        if not data:
                            return
                        self.request.sendall(data)
                        if node:
                            print('CI route',self.server.server_address[1],node,flush=True)
                            node=None


class Router(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True

    slots=threading.BoundedSemaphore(12)


def rebalance(pressure,drained,eligible,specs,hosts,now):
    # Require three consecutive observations and keep at least one live route.
    result=set(drained)
    for i,s in enumerate(specs):
        h=hosts.get(s['labels']['managed_host_id'])
        if not h or not h['online'] or not 0<=now-h['updated']<=30:
            pressure[i]=0
            result.discard(i)
            continue
        low=h['cpu_milli']<100 or h['memory_bytes']<128*1024**2 or h['disk_bytes']<256*1024**2
        pressure[i]=max(0,pressure[i])+1 if low else min(0,pressure[i])-1
        if pressure[i]>=3 and 1-i in eligible:
            result.add(i)
        if pressure[i]<=-3 and i in eligible:
            result.discard(i)
    return result if len(result)<2 else set()


def serve(query,rule):
    port=rule['listen']
    if not 1024<=port<=65535:
        raise ValueError('invalid listener')
    with Router(('127.0.0.1',port),Handler) as server:
        server.pool=Pool()
        threading.Thread(target=server.serve_forever,daemon=True).start()
        key=hashlib.sha256(json.dumps([rule[k] for k in FIELDS]+[port]).encode()).hexdigest()[:20]
        path=rule.get('health','/')
        misses=[0,0]
        cleanup={0,1}
        pressure=[0,0]
        drained=set()
        with concurrent.futures.ThreadPoolExecutor(2) as workers:
            while True:
                try:
                    config=json.loads(pathlib.Path('ops/ci-routes.json').read_text())
                    current=next((c for c in config if all(c.get(k)==rule[k] for k in (*FIELDS,*NODES,'listen'))),{})
                    weights=[current.get('weights',{}).get(n,1) for n in NODES]
                    policy=pathlib.Path('ops/ci-weight-'+key+'.json')
                    if policy.exists():
                        percent=json.loads(policy.read_text())['percent']
                        weights=[percent,100-percent]
                    if not current or not all(type(w)==int and 0<=w<=100 for w in weights):
                        raise ValueError('invalid route')
                    specs=resolve(query,rule)
                    futures=[workers.submit(checked,i,s,path) for i,s in enumerate(specs)]
                    routes=[]
                    for i,f in enumerate(futures):
                        cmd=f.result()
                        misses[i]=0 if cmd or specs[i]['migrating'] else misses[i]+1
                        if cmd and weights[i]:
                            routes.append((NODES[i],cmd,weights[i]))
                    eligible={0,1}
                    if (pathlib.Path('ops')/'capacity.json').exists():
                        from capacity import schedule
                        eligible=set()
                        try:
                            report=json.loads(pathlib.Path('ops/capacity-status.json').read_text())
                            if report['organization_id']==rule['organization_id']:
                                now=time.time()
                                ids=schedule(report['hosts'],2,200,192*1024**2,512*1024**2,now)
                                eligible={i for i,s in enumerate(specs) if s['labels']['managed_host_id'] in ids}
                                if current.get('rebalance') is True and len(specs)==2:
                                    drained=rebalance(pressure,drained,eligible,specs,report['hosts'],now)
                        except (OSError,ValueError,KeyError):
                            pass
                    if current.get('rebalance') is not True:
                        drained=set()
                    candidates=[r for r in routes if NODES.index(r[0]) not in drained]
                    routes=candidates or routes
                    server.pool.update(routes)
                    for i in range(2):
                        failover=i in eligible and (len(specs)==2 and current.get('failover') is True and
                            (misses[1-i]>=2 or 1-i in drained) and misses[i]==0 and weights[i] and weights[1-i] and
                            not any(s['migrating'] for s in specs) and any(n==NODES[i] for n,_,_ in routes))
                        if failover:
                            cleanup.add(i)
                            cmd=standby(i,key,specs[i],path)
                            if cmd:
                                routes=routes+[(NODES[i]+'-standby',cmd,weights[i])]
                                server.pool.update(routes)
                        elif i in cleanup:
                            standby(i,key,None,path)
                            cleanup.remove(i)
                    atomic(pathlib.Path('ops/ci-status-'+key+'.json'),dict(
                        drained=[NODES[i] for i in drained],key=key,name=current.get('name',rule['application_id'][:8]),port=port,
                        organization_id=rule['organization_id'],updated=int(time.time()),
                        local=bool(futures and futures[0].result()),aliyun=bool(futures and futures[1].result()),
                        percent=round(100*weights[0]/max(1,sum(weights))),
                        standby=any(n.endswith('-standby') for n,_,_ in routes)))
                except (OSError,KeyError,TypeError,ValueError,subprocess.SubprocessError) as exc:
                    print('CI route check',port,type(exc).__name__,flush=True)
                time.sleep(2)
