"""Fresh loopback connections through the actual API and Web proxy."""
import time,http.client,os,json
from pathlib import Path
start=time.monotonic()
fail=[]
versions={}
count=0
while time.monotonic()-start<240 and not Path('/run/od-api-roll/end').exists():
    for port,path,expected in [(18000,'/readyz',200),(5173,'/api/v1/meta/version',200),(18000,'/api/v1/projects',401)]:
        con=http.client.HTTPConnection('127.0.0.1',port,timeout=6)
        try:
            con.request('GET',path,headers={'Connection':'close'})
            r=con.getresponse()
            payload=r.read()
            if r.status!=expected:fail.append([count,port,r.status])
            if port==5173:
                v=json.loads(payload)['version']
                versions[v]=versions.get(v,0)+1
        except Exception as e:fail.append([count,port,type(e).__name__])
        finally:con.close()
        count+=1
    time.sleep(.35)
print(json.dumps(dict(count=count,failures=len(fail),sample=fail[:3],versions=versions)))
