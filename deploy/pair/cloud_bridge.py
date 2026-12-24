"""Retire legacy workstation schedulers after verified cloud migration."""
from pathlib import Path
import os,plistlib,subprocess,time,shutil,sys,json
base=Path.home()/'.local/share/owndock-dev'
agents=Path.home()/'Library/LaunchAgents'
archive=base/'cloud/retired'
user='gui/'+str(os.getuid())
def agent(name):
    return agents/('local.owndock.'+name+'.plist')
def run(*args):
    subprocess.run(list(map(str,args)),check=True)
def stop(name):
    path=agent(name)
    if not path.is_file() or (archive/path.name).exists():
        raise RuntimeError('unexpected agent state')
    run('launchctl','bootout',user,path)
    path.rename(archive/path.name)
def start(name,args):
    cfg=plistlib.loads(agent('cloud').read_bytes())
    path=agent(name)
    cfg.update(Label=path.stem,ProgramArguments=args,WorkingDirectory=str(base),StandardErrorPath=str(base/('cloud/'+name+'.err')),StandardOutPath=str(base/('cloud/'+name+'.log')))
    with path.open('xb') as f:
        plistlib.dump(cfg,f)
    run('launchctl','bootstrap',user,path)
import re
def main():
    if len(sys.argv)!=2 or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',sys.argv[1]):
        raise SystemExit('Supply a control host SSH alias')
    host=sys.argv[1]

    archive.mkdir(mode=0o700,exist_ok=True)
    if json.loads((base/'ops/status.json').read_text())['pending'] or (base/'ops/backup-running.json').exists():
        raise RuntimeError('busy')
    for name in ['ops','cloud-status','ha-client','ha-tunnel']:
        if not agent(name).is_file():
            raise RuntimeError('missing '+name)
    shutil.copyfile(Path(__file__).with_name('builder_heartbeat.py'),base/'cloud/builder_heartbeat.py')
    start('builder-pulse',['/usr/bin/python3',str(base/'cloud/builder_heartbeat.py'),host])
    time.sleep(6)
    run('ssh','-o','StrictHostKeyChecking=yes','root@'+host,'test -s /var/lib/owndock-control/ops/builder-pulse.json && curl -fsS --max-time 6 -o /dev/null http://127.0.0.1:20803/ok')
    for name in ['cloud-status','ha-client','ha-tunnel','ops']:
        stop(name)
    args=['/usr/bin/ssh','-NT','-o','StrictHostKeyChecking=yes','-o','BatchMode=yes','-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=12']
    for port in [18740,18741,18742]:
        args.extend(['-L','127.0.0.1:%s:127.0.0.1:20803'%port])
    start('private-ports',args+['root@'+host])
if __name__=='__main__':main()
