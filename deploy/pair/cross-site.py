"""Operator-run, isolated takeover across two SSH hosts. Never switches production."""
import socket,socketserver,time,tempfile,contextlib,argparse,os,secrets,subprocess,tarfile,sys
from pathlib import Path

def remote(host,script,**kw):
    return subprocess.run(['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
        'root@'+host,'set -eu; umask 077; '+script],check=True,timeout=1200,**kw)

def run(lab,login,primary,secondary):
    token=secrets.token_hex(12)
    folder='/var/tmp/od-site-'+token
    hosts=[]
    node='od-dr-'+token
    def cmd(host,script):
        remote(host,'cd '+folder+'; '+script)
    def destroy(host):
        cmd(host,'if docker inspect '+node+' >/dev/null 2>&1;then docker rm --force --volumes '+node+' >/dev/null;fi')
    def db(archive):
        cmd(secondary,'bash site-db.sh '+node+' '+archive)
    def api(phase):
        print(primary,phase,flush=True)
        cmd(primary,'test $(awk \'/MemAvailable/{print $2}\' /proc/meminfo) -gt 520000;docker run --network none --pull=never --memory=108m --memory-swap=108m --cpus=0.35 --oom-score-adj=900 --name '+node+' --label net.owndock.drill=isolated --label net.owndock.disposable=true -e GOMEMLIMIT=42MiB -e GOMAXPROCS=1 -d --entrypoint sleep mongo:7.0.43-jammy infinity >/dev/null')
        cmd(primary,'bash site-api.sh '+phase+' '+node)
        destroy(primary)

    try:
        for host in (primary,secondary):
            remote(host,"test $(awk '/MemAvailable/{print $2}' /proc/meminfo) -gt 420000; docker image inspect mongo:7.0.43-jammy >/dev/null; mkdir -m700 "+folder)
            hosts.append(host)
            with (lab/('stage-'+token)).open('xb+') as f:
                try:
                    with tarfile.open(fileobj=f,mode='w:gz',compresslevel=1) as pack:
                        for src,name in [(lab/'restored','restored'),(login,'login'),(lab/'server.amd64','server')]+[(Path(__file__).with_name(n),n) for n in ('site-api.sh','site-db.sh','site-probe.py','site-stream.py')]:
                            pack.add(src,arcname=name)
                    f.seek(0)
                    remote(host,'cd '+folder+'; tar xzf -;chmod 700 server;cd restored;sha256sum --quiet -c oplog.sha256',stdin=f)
                finally:os.unlink(f.name)
            print(host,'verified staging',flush=True)
        db('restored/db.gz')
        with tempfile.TemporaryDirectory(dir='/tmp') as td,contextlib.ExitStack() as stack:
            local=td+'/mongo'
            class Stream(socketserver.BaseRequestHandler):
                def handle(self):
                    subprocess.run(['ssh','-T','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes',
                        'root@'+secondary,'cd '+folder+' && python site-stream.py'],
                        stdin=self.request,stdout=self.request,timeout=300)
            class Relay(socketserver.ThreadingUnixStreamServer):
                daemon_threads=True
            import threading
            relay=stack.enter_context(Relay(local,Stream))
            threading.Thread(target=relay.serve_forever,daemon=True).start()
            stack.callback(relay.shutdown)
            for host,flag,path in [(primary,'-R',folder+'/link:'+local)]:
                tunnel=subprocess.Popen(['ssh','-N','-T','-o','ExitOnForwardFailure=yes','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes',flag,path,'root@'+host])
                stack.callback(tunnel.wait)
                stack.callback(tunnel.terminate)
                time.sleep(4)
                if tunnel.poll()!=None:raise RuntimeError('tunnel failed')
            api('primary')
            destroy(secondary)
            print('isolated database fenced, rebuilding from vault',flush=True)
            db('restored/db.gz')
            cmd(secondary,'bash site-api.sh secondary '+node)
            cmd(secondary,'docker exec '+node+' mongodump --quiet --oplog --archive --gzip >return.gz;sha256sum return.gz >return.sha256')
            destroy(secondary)
            with tempfile.TemporaryFile() as f:
                remote(secondary,'cd '+folder+';tar cf - return.gz return.sha256',stdout=f)
                f.seek(0)
                remote(primary,'cd '+folder+';tar xf - return.gz return.sha256;sha256sum --quiet -c return.sha256',stdin=f)
            print('return archive verified on primary',flush=True)
            cmd(secondary,'sha256sum --quiet -c return.sha256')
            db('return.gz')
            api('failback')
    finally:
        for host in hosts:
            try:
                destroy(host)
                remote(host,'rm -rf -- '+folder+'; test ! -e '+folder)
            except Exception:print('cleanup required',host,folder,file=sys.stderr)

if __name__=='__main__':
    import re
    os.umask(0o077)
    a=argparse.ArgumentParser()
    a.add_argument('lab',type=Path)
    a.add_argument('login',type=Path)
    a.add_argument('primary')
    a.add_argument('secondary')
    a.add_argument('--confirm-isolated',action='store_true',required=True)
    args=a.parse_args()
    if args.primary==args.secondary or not all(re.fullmatch('[a-zA-Z0-9.-]+',h) for h in (args.primary,args.secondary)):
        a.error('two distinct SSH aliases required')
    ident=secrets.token_hex(16)
    start,clock=int(time.time()),time.monotonic()
    state='failed'
    try:
        run(args.lab,args.login,args.primary,args.secondary)
        state='ok'
    finally:
        duration=round(1000*(time.monotonic()-clock))
        print('isolated drill',ident,state,duration,'ms',flush=True)
        remote(args.primary,'cd /var/lib/owndock-control && python3 -B /opt/owndock-control/drills.py %s %s %d %d'%(ident,state,start,duration))
