"""Only root can stage a binary. The owner submits its exact digest once."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,time,grp,shutil

BASE=Path('/opt/owndock-control')
STAGE=BASE/'server.pitr-stage'
STATE=Path('upgrade-state.json')

def publish(state,digest):
    tmp=STATE.with_suffix('.tmp')
    tmp.write_text(json.dumps(dict(state=state,digest=digest,updated=int(time.time()))))
    os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
    tmp.chmod(0o640)
    tmp.replace(STATE)

def verify():
    st=STAGE.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode&0o022 or not st.st_mode&0o100:
        raise ValueError('untrusted candidate')
    h=hashlib.sha256()
    with STAGE.open('rb') as f:
        for chunk in iter(lambda:f.read(131072),b''):h.update(chunk)
    return h.hexdigest()

def idle():
    script="""const admin=db.getSiblingDB("admin");
    if(!admin.auth("odAdmin",require("fs").readFileSync(0,"utf8").trim()))quit(1);
    const d=db.getSiblingDB("owndock_demo");
    const active={status:{$nin:["succeeded","failed","canceled"]}};
    if(d.builds.countDocuments(active)||d.deployments.countDocuments(active)||d.terminal_sessions.countDocuments({active:true}))quit(2);
    print("idle")"""
    with open('db.pass','rb') as f:
        out=subprocess.check_output(['docker','exec','-i','od-cloud-db','mongosh','--quiet','--port','27137','--eval',script],stdin=f,timeout=25)
    if out.strip()!=b'idle':raise ValueError('busy')

def run(digest):
    import guard
    state=json.loads(STATE.read_text())
    if state['state']!='ready' or state['digest']!=digest or verify()!=digest:raise ValueError('candidate')
    guard.check(guard.available(),shutil.disk_usage('.').free,180)
    idle()
    publish('running',digest)
    try:
        subprocess.run(['bash',str(BASE/'prepare-api-bridge.sh')],check=True)
        for name in ('api-probe.py','roll-api.sh','monitored-switch.sh'):
            shutil.copyfile(str(BASE/name),'/run/od-api-roll/'+name)
        subprocess.run(['bash','/run/od-api-roll/roll-api.sh','check'],check=True)
        idle()
        subprocess.run(['bash','/run/od-api-roll/monitored-switch.sh'],check=True)
        if not STAGE.samefile(BASE/'server'):raise ValueError('unexpected binary')
        finish()
    except Exception:
        publish('check_required',digest)
        raise
    publish('ok',digest)

def finish():
    # Never remove the bridge while it could still carry traffic.
    tables=subprocess.check_output(['nft','list','tables'])
    if b'od_api_roll' in tables:raise ValueError('routing active')
    subprocess.run(['curl','--interface','127.0.0.2','--max-time','6','-fsS','http://127.0.0.1:18000/readyz'],check=True)
    for _ in range(90):
        if not subprocess.check_output(['ss','-Htn','state','established','sport = :18081']).strip():break
        time.sleep(1)
    else:raise ValueError('draining')
    subprocess.run(['systemctl','stop','od-api-bridge'],check=True)
    os.rename('/run/od-api-roll','/run/od-api-roll.completed-'+str(int(time.time()*1000)))
    STAGE.unlink()

if __name__=='__main__':
    import sys
    if len(sys.argv)!=2 or sys.argv[1]!=verify() or Path('/run/od-api-roll').exists():
        raise SystemExit('verify candidate and previous handoff')
    publish('ready',sys.argv[1])
