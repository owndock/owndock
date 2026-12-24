"""Read-only host sampling and deterministic, capacity-bounded placement."""
import concurrent.futures
import json
import re
import shlex
import subprocess
import time



def sample(text,previous=None):
    cpu=[int(x) for x in re.search(r'^cpu +(.+)$',text,re.M)[1].split()[:8]]
    cores=len(re.findall(r'^cpu[0-9]+ ',text,re.M))
    mem=int(re.search(r'^MemAvailable:\s+(\d+)',text,re.M)[1])*1024
    disk=int(re.search(r'^disk (\d+)',text,re.M)[1])
    ticks=sum(cpu)
    idle=cpu[3]+cpu[4]
    if previous is None or ticks<=previous[0]:
        free=0
    else:
        free=min(cores*1000,max(0,cores*1000*(idle-previous[1])//(ticks-previous[0])))
    return dict(cpu_milli=free,memory_bytes=mem,disk_bytes=disk), (ticks,idle)


def schedule(nodes,count,cpu,memory,disk,now):
    """One replica per host. The most constrained dimension determines headroom."""
    if min(cpu,memory,disk,count)<=0:
        raise ValueError('positive resource requests required')
    ranked=[]
    for host,n in nodes.items():
        if not n['online'] or not 0<=now-n['updated']<=30:
            continue
        score=min(n['cpu_milli']/cpu,n['memory_bytes']/memory,n['disk_bytes']/disk)
        if score>=1:
            ranked.append((-score,host))
    return [host for _,host in sorted(ranked)[:count]]


def collect(node):
    from placement import SSH
    script='cat /proc/meminfo /proc/stat; df -Pk /var/lib/docker | tail -1 | awk \'{printf "disk %.0f\\n",$4*1024}\''
    if node=='local':
        cmd=['docker','exec','oddev-engine','sh','-c',script]
    else:
        if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9.-]{0,100}',node):
            raise ValueError('invalid SSH alias')
        cmd=SSH+['root@'+node,script]
    return subprocess.check_output(cmd,text=True,timeout=8,stderr=subprocess.DEVNULL)


def serve(root,query):
    from placement import atomic
    cfg=json.loads((root/'capacity.json').read_text())
    previous={}
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        while True:
            try:
                org=cfg['organization_id']
                if not re.fullmatch('[a-f0-9]{32}',org):
                    raise ValueError('invalid organization')
                online=query('db.managed_hosts.distinct("_id",{organization_id:'+json.dumps(org)+
                    ',status:"online",last_seen_at:{$gt:new Date(Date.now()-90000)}})')
                jobs={h:pool.submit(collect,node) for h,node in cfg['hosts'].items() if h in online}
                hosts={}
                for h,job in jobs.items():
                    try:
                        data,clock=sample(job.result(),previous.get(h))
                        if h in previous:
                            data.update(updated=int(time.time()),online=True)
                            hosts[h]=data
                        previous[h]=clock
                    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
                        previous.pop(h,None)
                atomic(root/'capacity-status.json',dict(organization_id=org,hosts=hosts))
            except (OSError,ValueError,subprocess.SubprocessError):
                previous.clear()
            time.sleep(5)
