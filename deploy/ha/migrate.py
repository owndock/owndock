"""Offline, single-writer migration for explicitly labelled local Docker volumes."""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import time
import uuid

LABEL='net.owndock.migratable'
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=12','-o','ConnectionAttempts=3',
     '-o','ControlMaster=auto','-o','ControlPersist=45','-o','ControlPath=~/.ssh/od-move-%C',
     '-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3','root@aliyun']


def command(node,*args):
    if node=='local':
        return ['docker','exec','-i','oddev-engine',*args]
    if node=='aliyun':
        return SSH+[shlex.join(args)]
    raise ValueError('unknown host')


def run(node,*args):
    return subprocess.check_output(command(node,*args),stdin=subprocess.DEVNULL,timeout=90,text=True).strip()


def inspect(node,name):
    return json.loads(run(node,'docker','inspect',name))[0]


def volume(node,name,service):
    v=json.loads(run(node,'docker','volume','inspect',name))[0]
    if (v['Driver']!='local' or v.get('Options') or (v.get('Labels') or {}).get(LABEL)!=service
            or v['Mountpoint']!='/var/lib/docker/volumes/'+name+'/_data'):
        raise ValueError('dedicated local volume required')
    return v['Mountpoint']


def tool(node):
    return '/od-volume-stream' if node=='local' else '/usr/local/bin/od-volume-stream'


def transfer(src,dst,origin,target):
    digest=hashlib.sha256()
    with subprocess.Popen(command(src,tool(src),'export',origin),stdout=subprocess.PIPE) as reader:
        try:
            with subprocess.Popen(command(dst,tool(dst),'restore',target),stdin=subprocess.PIPE) as writer:
                try:
                    while True:
                        block=reader.stdout.read(262144)
                        if not block:
                            break
                        digest.update(block)
                        writer.stdin.write(block)
                    writer.stdin.close()
                    if writer.wait(timeout=90) or reader.wait(timeout=90):
                        raise RuntimeError('incomplete volume transfer')
                finally:
                    if writer.poll() is None:
                        writer.kill()
        finally:
            if reader.poll() is None:
                reader.kill()
    if run(dst,tool(dst),'digest',target)!=digest.hexdigest():
        raise RuntimeError('volume mismatch')
    return digest.hexdigest()


def probe(node,cid,port,path):
    ns=run(node,'docker','inspect','--format','{{.NetworkSettings.SandboxKey}}',cid)
    if not re.fullmatch('/var/run/docker/netns/[0-9a-f]{12}',ns):
        return False
    binary='/od-ci-stream' if node=='local' else '/usr/local/bin/owndock-ci-stream'
    req=('GET '+path+' HTTP/1.0\r\nHost: localhost\r\n\r\n').encode()
    resp=subprocess.check_output(command(node,'nsenter','--net='+ns,binary,'--stdio',str(port)),input=req,timeout=8)
    return bool(re.match(rb'HTTP/1\.[01] 2\d\d ',resp))


def migrate(src,name,service,image,port,path,journal):
    dst='aliyun' if src=='local' else 'local'
    if (not re.fullmatch('[a-z0-9][a-z0-9-]{0,39}',service) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]*',name)
        or not re.fullmatch('sha256:[0-9a-f]{64}',image) or not 1<=port<=65535 or not re.fullmatch('/[a-zA-Z0-9_./-]*',path)):
        raise ValueError('invalid migration plan')
    data=inspect(src,name)
    cfg=data['Config']
    host=data['HostConfig']
    mounts=data['Mounts']
    if ((cfg.get('Labels') or {}).get(LABEL)!=service or not data['State']['Running']
        or host['RestartPolicy']['Name'] not in ('','no') or not 1<=len(mounts)<=16
        or any(m['Type']!='volume' for m in mounts) or host['PortBindings']
        or host['NetworkMode']!='bridge' or host['Privileged'] or cfg.get('Env') and
        any(not e.startswith('PATH=') for e in cfg['Env'])):
        raise ValueError('requires dedicated volumes, image defaults, bridge and no restart policy')
    for node,ref in [(src,data['Image']),(dst,image)]:
        meta=json.loads(run(node,'docker','image','inspect',ref))[0]
        if meta['Id']!=ref or meta['Config'].get('Volumes') or any((cfg.get(k) or None)!=(meta['Config'].get(k) or None) for k in ('Cmd','Entrypoint','User','WorkingDir')):
            raise ValueError('incompatible image metadata')
    cid=data['Id']
    if run(dst,'docker','ps','-q','--filter','label='+LABEL+'='+service):
        raise ValueError('destination already active')
    target='od-move-'+uuid.uuid4().hex
    copies={}
    args=[]
    for m in mounts:
        vol,mount=m['Name'],m['Destination']
        if not re.fullmatch('/[a-zA-Z0-9_./-]+',mount) or '..' in mount.split('/'):
            raise ValueError('invalid mount')
        if vol not in copies:
            origin=volume(src,vol,service)
            if run(src,'docker','ps','-aq','--no-trunc','--filter','volume='+vol)!=cid:
                raise ValueError('shared source volume')
            name=target+'-'+str(len(copies))
            run(dst,'docker','volume','create','--label',LABEL+'='+service,name)
            dest=volume(dst,name,service)
            if run(dst,'docker','ps','-aq','--filter','volume='+name):
                raise ValueError('target in use')
            copies[vol]=(origin,dest,name)
        args.extend(['--mount','type=volume,volume-nocopy,source='+copies[vol][2]+',target='+mount+
                     ('' if m['RW'] else ',readonly')])
    def record(state,**more):
        journal.write(json.dumps(dict(state=state,source=cid,src=src,dst=dst,target=target,time=time.time(),**more))+'\n')
        journal.flush()
        os.fsync(journal.fileno())
    record('prepared',volumes={k:v[2] for k,v in copies.items()})
    run(src,'docker','stop','-t','30',cid)
    may_write=False
    try:
        state=inspect(src,cid)['State']
        if state['Running'] or state['ExitCode']==137:
            raise RuntimeError('unclean source shutdown')
        record('stopped')
        digests={}
        for vol,(origin,dest,newvol) in copies.items():
            digests[vol]=transfer(src,dst,origin,dest)
            record('copying',completed=len(digests),total=len(copies))
        record('verified',sha256=digests)
        for vol,(origin,dest,newvol) in copies.items():
            if (run(src,'docker','ps','-q','--filter','volume='+vol) or
                run(dst,'docker','ps','-q','--filter','volume='+newvol) or
                run(src,tool(src),'digest',origin)!=digests[vol]):
                raise RuntimeError('volume changed before cutover')
        new=run(dst,'docker','create','--pull=never','--label',LABEL+'='+service,'--name',target,
            *args,'--network=bridge',
            '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=96',
            '--cpus='+str((host['NanoCpus'] or 100000000)/1e9),'--memory='+str(host['Memory'] or 67108864),image)
        record('starting',container=new)
        may_write=True
        run(dst,'docker','start',new)
        for _ in range(5):
            time.sleep(1)
            try:
                if probe(dst,new,port,path):
                    record('active',container=new)
                    return dict(node=dst,container=new,volumes=[v[2] for v in copies.values()],digests=digests)
            except (subprocess.SubprocessError,OSError):
                pass
        raise RuntimeError('target unconfirmed; source remains fenced')
    except Exception:
        if not may_write:
            run(src,'docker','start',cid)
            record('reverted')
        else:
            record('needs_review')
        raise


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('src',choices=['local','aliyun'])
    parser.add_argument('name')
    parser.add_argument('service')
    parser.add_argument('image')
    parser.add_argument('port',type=int)
    parser.add_argument('path')
    parser.add_argument('journal',type=pathlib.Path)
    args=vars(parser.parse_args())
    with args.pop('journal').open('a') as journal:
        fcntl.flock(journal,fcntl.LOCK_EX|fcntl.LOCK_NB)
        print(json.dumps(migrate(**args,journal=journal)))
