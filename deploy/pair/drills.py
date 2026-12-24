"""Bounded operator drill history, independent of the backup selection window."""
import fcntl,grp,json,os,time
from pathlib import Path

ledger=Path('drills.json')

def record(row):
    if row['action'] not in ('site_drill','db_restore','db_replay','restore'):raise ValueError('action')
    with open('drills.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        rows=json.loads(ledger.read_text()) if ledger.exists() else []
        rows=[r for r in rows if r['snapshot']!=row['snapshot']]
        tmp=ledger.with_suffix('.tmp')
        tmp.write_text(json.dumps([row]+rows[:199]))
        os.chown(str(tmp),-1,grp.getgrnam('od-control').gr_gid)
        tmp.chmod(0o640)
        tmp.replace(ledger)

if __name__=='__main__':
    import sys,re
    ident,state,start,duration=sys.argv[1:]
    if not re.fullmatch('[a-f0-9]{32}',ident) or state not in ('ok','failed'):raise ValueError('result')
    record(dict(action='site_drill',snapshot=ident,node='pair',actor='operator',state=state,
                started=int(start),finished=int(time.time()),duration_ms=int(duration),records=0,size=0))
