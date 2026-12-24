import json,sys
try:
    from urllib.request import Request,urlopen
except ImportError:
    from urllib2 import Request,urlopen

def call(route,body=None,token=''):
    req=Request('http://127.0.0.1:18000/api/v1/'+route,body,{'Content-Type':'application/json','Authorization':'Bearer '+token})
    return json.loads(urlopen(req,timeout=20).read())

token=call('auth/login',open('login','rb').read())['access_token']
phase=sys.argv[1]
before=call('projects',None,token)['items']
assert before
if phase=='secondary':
    project=call('projects',b'{"name":"dr-write-probe"}',token)
    assert project['id']
rows=call('projects',None,token)['items']
if phase!='primary':assert any(p['name']=='dr-write-probe' for p in rows)
print('%s authenticated projects %d'%(phase,len(rows)))
