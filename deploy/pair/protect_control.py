"""Prefer reclaiming maintenance workers over the active database and API."""
import json,os,subprocess
from pathlib import Path

def adjust(pid,group,comm,score):
    if pid<=1 or not group or score not in (-250,-150):raise ValueError('unexpected target')
    # Keep the directory descriptor pinned even if the numeric PID is reused.
    fd=os.open('/proc/'+str(pid),os.O_RDONLY|os.O_DIRECTORY)
    try:
        def read(name):
            with os.fdopen(os.open(name,os.O_RDONLY,dir_fd=fd)) as f:return f.read().strip()
        if read('comm')!=comm or not any(group in line.split(':',2)[-1].split('/') for line in read('cgroup').splitlines()):
            raise ValueError('unexpected cgroup or process')
        if int(read('oom_score_adj'))>score:
            with os.fdopen(os.open('oom_score_adj',os.O_WRONLY,dir_fd=fd),'w') as out:out.write(str(score))
        print(comm,read('oom_score_adj'))
    finally:os.close(fd)

if __name__=='__main__':
    db=json.loads(subprocess.check_output(['docker','inspect','--type','container','od-cloud-db']))[0]
    if db['Name']!='/od-cloud-db' or not db['State']['Running']:raise ValueError('database offline')
    adjust(db['State']['Pid'],db['Id'],'mongod',-250)
    api=int(subprocess.check_output(['systemctl','show','-p','MainPID','--value','owndock-control.service']))
    adjust(api,'owndock-control.service','server',-150)
