"""Run against the disposable od-ha-lab only. Start the three guests with vm.sh first."""
import concurrent.futures
import pathlib
import subprocess
import sys
import threading
import time
import urllib.request

from client import Client, Forward
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from capacity import sample, schedule

ports=[18751,18752,18753]
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get(port,path):
    with opener.open(f'http://127.0.0.1:{port}/{path}',timeout=3) as resp:
        return resp.read().decode().strip()


def plan():
    def read(port):
        try:
            _,clock=sample(get(port,'stats'))
            time.sleep(.55)
            info,_=sample(get(port,'stats'),clock)
            return dict(info,online=True,updated=time.time())
        except (OSError,ValueError,TypeError):
            return None
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        nodes={p:s for p,s in zip(ports,pool.map(read,ports)) if s}
    selected=schedule(nodes,2,250,100*1024**2,1024**2,time.time())
    print('capacity',nodes,'selected',selected,flush=True)
    return tuple(selected)


def lab(*args):
    subprocess.run(['docker','exec','od-ha-lab',*args],check=True,timeout=25)


def main():
    with Client(('127.0.0.1',18754),Forward) as proxy:
        threading.Thread(target=proxy.serve_forever,daemon=True).start()
        proxy.ready=plan()
        assert len(proxy.ready)==2
        victim=proxy.ready[0]
        n=str(victim-18750)
        marker=get(victim,'marker')
        boot=get(victim,'boot')
        assert get(18754,'marker')==marker
        # Validate the PID belongs to this particular guest inside the lab.
        lab('sh','-ec','pid=$(cat /tmp/vm$1.pid); grep -aq "/tmp/vol$1," /proc/$pid/cmdline; kill -KILL "$pid"','lab',n)
        start=time.monotonic()
        try:
            proxy.ready=plan()
            assert len(proxy.ready)==2 and victim not in proxy.ready
            for _ in range(4):
                assert get(18754,'marker')==get(proxy.ready[0],'marker')
            print('takeover seconds',round(time.monotonic()-start,2),flush=True)
        finally:
            lab('sh','/lab/vm.sh',n)
        for _ in range(30):
            time.sleep(1)
            try:
                new=get(victim,'boot')
                if new and new!=boot:
                    break
            except OSError:
                pass
        else:
            raise RuntimeError('guest did not restart')
        assert get(victim,'marker')==marker
        proxy.ready=plan()
        assert victim in proxy.ready
        print('recovered',boot,new,'disk intact',marker,'elapsed',round(time.monotonic()-start,2))
        proxy.shutdown()


if __name__=='__main__':
    main()
