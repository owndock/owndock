"""Collect both hosts through the existing read-only peer key."""
import json,os,subprocess,time,grp,socket,sys
from pathlib import Path
from capacity import sample

def read_capacity():
    # Use the export identity only. Retry a broken multiplexed connection
    # once over a fresh transport for this read-only command.
    args=['-o','BatchMode=yes','-i','/etc/owndock-pair/export','-F','/etc/owndock-pair/ssh','-T','peer','capacity']
    try:
        return subprocess.check_output(['ssh','-S','/run/od-capacity-link/peer']+args,timeout=4)
    except (subprocess.TimeoutExpired,subprocess.CalledProcessError):
        return subprocess.check_output(['ssh','-S','none']+args,timeout=5)

def collect():
    local = Path('/proc/meminfo').read_text()+Path('/proc/stat').read_text()
    fs = os.statvfs('/var/lib/docker')
    local += 'disk %d\n'%(fs.f_bavail*fs.f_frsize)
    yield 'control',local
    peer=read_capacity()
    yield 'peer',peer.decode()

def main():
    cfg=json.loads(Path('/etc/owndock-pair/capacity.json').read_text())
    cache=Path('capacity-sample.json')
    try:
        state=json.loads(cache.read_text())
        previous=state['previous']
        if not isinstance(previous,dict):previous={}
    except (FileNotFoundError,ValueError,KeyError,TypeError):
        previous={}
    hosts={}
    try:
        for name,text in collect():
            try:
                values,clock=sample(text,previous.get(name))
            except (TypeError,IndexError,ValueError):
                previous.pop(name,None)
                continue
            if name in previous and clock[0]>previous[name][0]:
                values.update(online=True,updated=int(time.time()))
                hosts[cfg[name]]=values
            previous[name]=clock
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        pass
    tmp=Path('cloud-capacity.tmp')
    tmp.write_text(json.dumps(dict(organization_id=cfg['org'],hosts=hosts)))
    os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    tmp.replace('cloud-capacity.json')
    tmp=Path('capacity-sample.tmp')
    tmp.write_text(json.dumps(dict(previous=previous,hosts=hosts)))
    tmp.replace(cache)

def heartbeat():
    address=os.getenv('NOTIFY_SOCKET')
    if address:
        if address.startswith('@'):
            address='\0'+address[1:]
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
            sock.sendto(b'WATCHDOG=1',address)

def watch():
    while True:
        start=time.monotonic()
        main()
        heartbeat()
        time.sleep(max(1,8-(time.monotonic()-start)))

if __name__=='__main__':
    if sys.argv[1:]==['--watch']:
        watch()
    else:
        main()
