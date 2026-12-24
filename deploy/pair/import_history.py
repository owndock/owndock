"""Run on the control node after a checked, encrypted repository copy."""
import fcntl,json,os
from pathlib import Path
from legacy_restore import verify
from cloud_jobs import history,save

def main():
    os.umask(0o077)
    lock=open('cloud-jobs.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX)
    jobs=json.loads(history.read_text())['jobs']
    old=json.loads(Path('ops/builder-status.json').read_text())['jobs']
    for job in old:
        if any(j['started']==job['started'] and j['action']==job['action'] for j in jobs):
            continue
        if job['state']=='running':
            raise ValueError('legacy queue busy')
        if job['action']=='backup' and job['state']=='ok':
            print('verified',job['snapshot'][:8],verify(job['snapshot']),flush=True)
        jobs.append(dict(job,legacy=True))
    save(jobs)
if __name__=='__main__':main()
