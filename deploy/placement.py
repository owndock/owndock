"""Owner-managed replicas for pre-approved stateless HTTP services."""
import contextlib
import fcntl
import hashlib
import http.client
import itertools
import json
import os
import pathlib
import re
import selectors
import shlex
import socket
import socketserver
import subprocess
import threading
import time

ROOT = pathlib.Path('ops')
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
       '-o', 'ConnectTimeout=4', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2']
LABEL = 'net.owndock.placement'
ID = re.compile('sha256:[0-9a-f]{64}')


def atomic(path, data):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data))
    os.replace(tmp, path)


def docker(node, *args):
    cmd = ['docker', *args]
    if node == 'aliyun':
        cmd = SSH + ['root@aliyun', ' '.join(shlex.quote(s) for s in cmd)]
    return subprocess.check_output(cmd, timeout=12, stderr=subprocess.DEVNULL, text=True).strip()


def healthy(port, path):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
    try:
        conn.request('GET', path, headers={'Connection':'close'})
        return 200 <= conn.getresponse().status < 400
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        ports = self.server.ports
        if not ports:
            return
        i = next(self.server.counter) % len(ports)
        for port in ports[i:] + ports[:i]:
            try:
                upstream = socket.create_connection(('127.0.0.1',port), timeout=2)
            except OSError:
                continue
            with upstream, selectors.DefaultSelector() as sel, contextlib.suppress(OSError):
                upstream.settimeout(30)
                self.request.settimeout(30)
                sel.register(self.request, selectors.EVENT_READ, upstream)
                sel.register(upstream, selectors.EVENT_READ, self.request)
                while True:
                    events = sel.select(timeout=60)
                    if not events:
                        return
                    for event, _ in events:
                        chunk = event.fileobj.recv(65536)
                        if not chunk:
                            return
                        event.data.sendall(chunk)
            return


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    ports = ()
    counter = itertools.count()


class Placement:
    def __init__(self, config):
        self.relay = config['relay']
        if not ID.fullmatch(self.relay):
            raise ValueError('invalid relay')
        self.name = config['name']
        self.port = config['port']
        self.target = config['container_port']
        self.path = config['health']
        self.images = {n: config[n] for n in ('local','aliyun')}
        if not (re.fullmatch('[a-z][a-z0-9-]{0,39}', self.name)
                and 1024 <= self.port <= 65530 and 0 < self.target < 65536
                and re.fullmatch('/[a-zA-Z0-9_./-]*', self.path)
                and all(ID.fullmatch(v) for v in self.images.values())):
            raise ValueError('invalid placement')
        self.key = hashlib.sha256((self.name+str(self.port)).encode()).hexdigest()[:16]
        self.socket = '/run/owndock-placement/'+self.key
        self.listener = self.tunnel = None
        self.state = 'stopped'
        self.known = set()

    def container(self, node, enabled):
        name = 'od-place-'+self.key+'-'+node
        def lookup(label):
            line = docker(node,'ps','-a','--no-trunc','--filter','name=^/'+label+'$',
                          '--format','{{.ID}}')
            if not line:
                return None
            info = json.loads(docker(node,'inspect',line))[0]
            if info['Config']['Labels'].get(LABEL) != self.key or info['Name'] != '/'+label:
                raise ValueError('foreign container')
            return info
        info = lookup(name)
        remote = node == 'aliyun'
        relay = lookup(name+'-relay') if remote else None
        valid = enabled and info and info['Image']==self.images[node] and info['State']['Running']
        bridge = lookup(name+'-loopback') if remote else None
        if bridge and (not valid or not bridge['State']['Running'] or bridge['Image']!=self.relay):
            docker(node,'rm','--force','--volumes',bridge['Id'])
            bridge = None
        if relay:
            if bridge and valid and relay['State']['Running'] and relay['Image']==self.relay and relay['HostConfig']['NetworkMode']=='container:'+info['Id']:
                return
            docker(node,'rm','--force','--volumes',relay['Id'])
        if info and not valid:
            docker(node,'rm','--force','--volumes',info['Id'])
        if not enabled:
            return
        opts = ['--label',LABEL+'='+self.key,'--cap-drop=ALL','--security-opt=no-new-privileges']
        if not valid:
            image = json.loads(docker(node,'image','inspect',self.images[node]))[0]
            if image['Config'].get('Volumes') or image['Id'] != self.images[node]:
                raise ValueError('stateless pinned image required')
            ports = ['--network=none'] if remote else ['-p',f'127.0.0.1:{self.port+1}:{self.target}']
            cid = docker(node,'run','--pull=never','-d','--name',name,*opts,
                   '--cpus=0.25','--memory=128m','--pids-limit=96',*ports,self.images[node])
        else:
            cid = info['Id']
        if remote:
            subprocess.run(SSH+['root@aliyun','install -d -m 700 '+self.socket],timeout=10,check=True,stderr=subprocess.DEVNULL)
            docker(node,'run','--pull=never','-d','--name',name+'-relay',*opts,
                   '--network=container:'+cid,'--cpus=0.1','--memory=32m','--pids-limit=32',
                   '-v',self.socket+':/socket','-e','SERVICE_PORT='+str(self.target),self.relay)
            if not bridge:
                docker(node,'run','--pull=never','-d','--name',name+'-loopback',*opts,
                       '--network=host','--cpus=0.1','--memory=32m','--pids-limit=32',
                       '-v',self.socket+':/socket:ro','-e','HOST_RELAY=1',
                       '-e','SERVICE_PORT='+str(self.port+2),self.relay)

    def stop_tunnel(self):
        if self.tunnel:
            self.tunnel.terminate()
            self.tunnel.wait(timeout=5)
            self.tunnel = None

    def close(self):
        if self.listener:
            self.listener.ports = ()
            self.listener.shutdown()
            self.listener.server_close()
            self.listener = None
        self.stop_tunnel()

    def reconcile(self, desired):
        if not desired:
            self.close()
        elif not self.listener:
            self.listener = Listener(('127.0.0.1',self.port),Relay)
            threading.Thread(target=self.listener.serve_forever,daemon=True).start()
        if self.listener and desired==1:
            self.listener.ports=tuple(p for p in self.listener.ports if p==self.port+1)
        ready = []
        errors = []
        for n,node in enumerate(('local','aliyun')):
            enabled = desired > n
            port = self.port + 1+n
            try:
                if not enabled and node=='aliyun':
                    self.stop_tunnel()
                if enabled:
                    self.known.discard(node)
                if enabled or node not in self.known:
                    self.container(node,enabled)
                if not enabled:
                    self.known.add(node)
                    continue
                if node=='aliyun' and (not self.tunnel or self.tunnel.poll() is not None):
                    self.tunnel = subprocess.Popen(SSH+['-o','ExitOnForwardFailure=yes','-N','-L',
                        f'127.0.0.1:{port}:127.0.0.1:{port}','root@aliyun'],stderr=subprocess.DEVNULL)
                    time.sleep(1)
                if healthy(port,self.path) and (node=='local' or self.tunnel.poll() is None):
                    ready.append(port)
                else:
                    errors.append(node)
            except Exception as err:
                print('placement',node,type(err).__name__)
                errors.append(node)
        if self.listener:
            self.listener.ports = tuple(ready)
        self.state = 'degraded' if errors else ('running' if desired else 'stopped')
        return dict(name=self.name,port=self.port,desired=desired,state=self.state,
                    local=self.port+1 in ready,aliyun=self.port+2 in ready,updated=int(time.time()))


def serve(root=ROOT):
    config = root/'placement.json'
    if not config.exists():
        return
    with (root/'placement.lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        service = Placement(json.loads(config.read_text()))
        try:
            while True:
                policy = root/'placement-policy.json'
                job = json.loads(policy.read_text()) if policy.exists() else {}
                desired = job.get('count',0) if job.get('name')==service.name else 0
                if desired not in (0,1,2):
                    raise ValueError('invalid desired replicas')
                status = service.reconcile(desired)
                atomic(root/'placement-status.json',status)
                time.sleep(5)
        finally:
            service.close()


if __name__=='__main__':
    os.umask(0o077)
    serve()
