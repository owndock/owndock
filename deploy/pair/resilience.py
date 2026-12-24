"""Bounded, serial drills and per-deadline reminders."""
import time

def due(jobs, databases, now):
    # One recent, verified copy per source, at most one success each week.
    for name in sorted(databases):
        if not databases[name].get('scheduled'):
            continue
        rows=[j for j in jobs if j.get('source')==name]
        if any(j['action']=='db_restore' and now-j['started']<(604800 if j['state']=='ok' else 86400) for j in rows):
            continue
        backup=next((j for j in rows if j['action']=='db_backup' and j['state']=='ok'
                     and j.get('engine')==databases[name]['engine']
                     and 0<=now-j['started']<j.get('days',14)*86400),None)
        if backup:
            return dict(action='db_restore',name=name,snapshot=backup['snapshot'],actor='timer')
    return None

def remind(worker,status,now):
    if not 0<=now-status.get('updated',0)<90:
        return
    for item in status.get('recovery',{}).get('instances',[]):
        left=item['expires']-now
        if not 0<left<=86400 or item.get('state') not in ('running','exited'):
            continue
        key='expiry/'+item['id']
        mark=str(item['expires'])+('/1' if left<=3600 else '/24')
        prev=worker.sql('select state from seen where id=?',(key,)).fetchone()
        if prev and prev[0] in (mark,str(item['expires'])+'/1'):
            continue
        deadline=time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime(item['expires']))
        worker.notify('恢复实例 '+item['source']+' / '+item['id'][:8]+' 将于 '+deadline+' 自动清理。如需保留，请在灾备中心续期。')
        worker.sql('insert or replace into seen values (?,?)',(key,mark))
