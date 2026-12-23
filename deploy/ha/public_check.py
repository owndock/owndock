"""Temporary HTTPS acceptance. Only expose the fixture's GET /ok response."""
import http.client
import http.server
import os
import re
import subprocess
import tempfile
import threading
import time


class Probe(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split('?')[0]!='/ok':
            self.send_error(404)
            return
        if self.server.fixture:
            node = self.server.fixture()
            if node is None:
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header('Cache-Control','no-store')
            self.end_headers()
            self.wfile.write(('v%d'%node).encode())
            return
        c=http.client.HTTPConnection('127.0.0.1',self.server.backend,timeout=5)
        try:
            c.request('GET','/ok')
            r=c.getresponse()
            data=r.read(32)
            if r.status!=200 or not re.fullmatch(rb'v[0-9]+\s*',data):
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header('Cache-Control','no-store')
            self.end_headers()
            self.wfile.write(data)
        finally:
            c.close()


def open_endpoint(backend,fixture=None):
    server=http.server.HTTPServer(('127.0.0.1',0),Probe)
    server.fixture=fixture
    server.backend=backend
    threading.Thread(target=server.serve_forever,daemon=True).start()
    key=tempfile.TemporaryDirectory()
    identity=key.name+'/id'
    subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','owndock-qa','-f',identity],check=True)
    cmd=['ssh','-T','-o','ProxyCommand=nc -X connect -x 127.0.0.1:7897 %h %p',
        '-o','UserKnownHostsFile='+os.path.abspath('known'),'-o','StrictHostKeyChecking=yes',
        '-o','IdentityAgent=none','-o','IdentitiesOnly=yes','-i',identity,
        '-o','ConnectTimeout=12','-o','ExitOnForwardFailure=yes','-R',
        '80:127.0.0.1:'+str(server.server_port),'qa'+os.urandom(4).hex()+'@localhost.run']
    if backend==18741:
        cmd[cmd.index('StrictHostKeyChecking=yes')]='StrictHostKeyChecking=accept-new'
        cmd[cmd.index('UserKnownHostsFile='+os.path.abspath('known'))]='UserKnownHostsFile='+key.name+'/known'
        cmd[-1:]=['-p','443','a.pinggy.io']
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    timer=threading.Timer(35,p.terminate)
    timer.start()
    try:
        for line in p.stdout:
            match=re.search(r'tunneled with tls termination, (https://[a-z0-9.-]+\.lhr\.life)',line)
            if backend==18741:
                match=re.search(r'(https://[a-z0-9-]+\.(?:run\.pinggy-free\.link|free\.pinggy\.net))',line)
            if match:
                key.cleanup()
                p.probe_server=server
                return p,match[1]
        raise RuntimeError('temporary tunnel unavailable')
    finally:
        timer.cancel()
        if not hasattr(p,'probe_server'):
            p.terminate()
            server.shutdown()
            server.server_close()
            key.cleanup()


def read(url):
    return subprocess.run(['curl','-H','X-Pinggy-No-Screen: true','--max-time','15','-fsS','--proxy','http://127.0.0.1:7897',url+'/ok?qa='+os.urandom(8).hex()],
        stdout=subprocess.PIPE).stdout.strip()


class HTTPSPool:
    """Only idempotent fixture GETs can be retried across independent ingress URLs."""
    def __init__(self, urls):
        if len(set(urls)) < 2:
            raise ValueError('independent endpoints required')
        self.urls = list(urls)
        self.index = 0

    def get(self):
        for _ in self.urls:
            index = self.index
            self.index = (index+1) % len(self.urls)
            data = read(self.urls[index])
            if re.fullmatch(rb'v[0-9]+', data):
                return index, data
        raise RuntimeError('no reachable ingress')


if __name__=='__main__':
    endpoints=[]
    try:
        for port in [18741,18740]:
            endpoints.append(open_endpoint(port))
        assert endpoints[0][1]!=endpoints[1][1]
        time.sleep(3)
        for proc,url in endpoints:
            for _ in range(4):
                result=read(url)
                if re.fullmatch(rb'v[0-9]+',result):
                    break
                time.sleep(2)
            print(url,result[:24],flush=True)
            assert re.fullmatch(rb'v[0-9]+',result)
        endpoints[0][0].terminate()
        endpoints[0][0].wait(timeout=5)
        time.sleep(3)
        for i,(_,url) in enumerate(endpoints):
            if read(url)==result:
                print('active endpoint',i+1)
                assert i==1
                break
        else:
            raise RuntimeError('no reachable ingress')
    finally:
        for p,_ in endpoints:
            p.terminate()
            p.wait(timeout=5)
            p.probe_server.shutdown()
            p.probe_server.server_close()
