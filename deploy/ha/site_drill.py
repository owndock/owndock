"""Temporary HTTPS frontends for two simulated sites. Expose only synthetic node labels."""
import concurrent.futures
import json
import subprocess
import threading
import time
import urllib.request

from drill import lab, ports
from public_check import HTTPSPool, open_endpoint, read

http = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(port,field):
    with http.open(f'http://127.0.0.1:{port}/{field}',timeout=1.5) as response:
        return response.read(64).strip()


class Sites:
    def __init__(self,markers):
        self.markers=markers
        self.lock=threading.Lock()
        self.ready=[]
        self.turn=0
        self.good=dict.fromkeys(markers,0)

    def probe(self,port):
        try:
            return fetch(port,'marker')==self.markers[port]
        except OSError:
            return False

    def monitor(self,stop):
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            while not stop.is_set():
                results=list(pool.map(self.probe,self.markers))
                with self.lock:
                    for port,ok in zip(self.markers,results):
                        self.good[port]=min(2,self.good[port]+1) if ok else 0
                    self.ready=[p for p,count in self.good.items() if count>=2]
                stop.wait(.4)

    def route(self):
        with self.lock:
            self.turn+=1
            index=self.turn%max(1,len(self.ready))
            choices=self.ready[index:]+self.ready[:index]
        for port in choices:
            if self.probe(port):
                return port-18750
        return None

    def wait(self,expected):
        until=time.monotonic()+30
        while time.monotonic()<until:
            with self.lock:
                if self.ready==expected:
                    return
            time.sleep(.1)
        raise RuntimeError('site readiness timeout')


def requests(url,n,expected):
    rows=[read(url) for _ in range(n)]
    print('requests',rows,flush=True)
    if set(rows)!=expected:
        raise RuntimeError('unexpected response distribution')


def main():
    label=subprocess.check_output(['docker','inspect','-f','{{index .Config.Labels "net.owndock.drill"}}','od-ha-lab'],text=True)
    if label.strip()!='isolated':
        raise ValueError('dedicated lab required')
    markers={p:fetch(p,'marker') for p in ports}
    if len(set(markers.values()))!=3 or not all(markers.values()):
        raise ValueError('distinct markers required')
    boots={p:fetch(p,'boot') for p in ports}
    stop=threading.Event()
    endpoints=[]
    pools=[Sites(markers),Sites(markers)]
    try:
        for port,pool in zip((18741,18740),pools):
            threading.Thread(target=pool.monitor,args=(stop,),daemon=True).start()
            pool.wait(ports)
            endpoints.append(open_endpoint(port,pool.route))
        time.sleep(3)
        for _,url in endpoints:
            requests(url,3,{b'v1',b'v2',b'v3'})
        down=[]
        try:
            start=time.monotonic()
            for n in ('1','2'):
                lab('sh','-ec','pid=$(cat /tmp/vm$1.pid); grep -aq "/tmp/vol$1," /proc/$pid/cmdline; kill -KILL "$pid"','lab',n)
                down.append(n)
            for pool in pools:
                pool.wait([18753])
            print('site A removed seconds',round(time.monotonic()-start,2),flush=True)
            for _,url in endpoints:
                requests(url,2,{b'v3'})
            public=HTTPSPool([url for _,url in endpoints])
            if [public.get(),public.get()]!=[(0,b'v3'),(1,b'v3')]:
                raise RuntimeError('HTTPS round robin failed')
            first,url=endpoints[0]
            first.terminate()
            first.wait(timeout=6)
            start=time.monotonic()
            if public.get()!=(1,b'v3'):
                raise RuntimeError('automatic HTTPS failover failed')
            print('automatic HTTPS failover seconds',round(time.monotonic()-start,2),flush=True)
            requests(endpoints[1][1],2,{b'v3'})
        finally:
            for n in down:
                lab('sh','/lab/vm.sh',n)
        pools[1].wait(ports)
        if any(fetch(p,'boot')==boots[p] for p in ports[:2]) or fetch(ports[2],'boot')!=boots[ports[2]]:
            raise RuntimeError('incorrect reboot scope')
        requests(endpoints[1][1],6,{b'v1',b'v2',b'v3'})
        print('recovered both guests with original disks',flush=True)
    finally:
        stop.set()
        for proc,_ in endpoints:
            proc.terminate()
            proc.wait(timeout=6)
            proc.probe_server.shutdown()
            proc.probe_server.server_close()


if __name__=='__main__':
    main()
