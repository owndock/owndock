import tempfile,os,sqlite3,json,importlib.util,pathlib
spec=importlib.util.spec_from_file_location("worker",pathlib.Path(__file__).with_name("ops-worker.py"))
w=importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
with tempfile.TemporaryDirectory() as tmp:
 os.environ['RESTIC_REPOSITORY']=tmp+'/repo'
 os.environ['RESTIC_PASSWORD']='isolated-drill'
 os.environ.pop('RESTIC_PASSWORD_FILE',None)
 w.restic=['restic']
 w.conn=sqlite3.connect(':memory:');w.sql=w.conn.execute
 w.sql('create table jobs(snapshot,started,action,state)')
 w.run(['restic','init'])
 for i in range(10):
  t=w.tag if i!=0 else 'protected'
  line=w.run(['restic','backup','--stdin','--stdin-filename','bundle.tar','--tag',t,'--json'],input=str(i).encode()).splitlines()[-1]
  sid=json.loads(line)['snapshot_id']
  if i==0:continue
  for a in ('backup','restore'): w.sql("insert into jobs values(?,?,?,'ok')",(sid,1700000000+i,a))
 w.retain()
 kept=json.loads(w.run(['restic','snapshots','--json']))
 print('retained',len(kept));assert len(kept)==8 and any(x['tags']==['protected'] for x in kept)
 w.run(['restic','check','--read-data'])
 assert len(w.expired([(i,1700000000+i*86400*32) for i in range(10)]))==3
 w.sql('create table probes(name primary key,failures)');w.sql('create table queue(message)')
 for val in (84,85,92,90,91,40):w.observe('演练 · 构建临时盘达到 85%',val<85)
 msgs=list(w.sql('select message from queue'))
 assert len(msgs)==2
 assert "失败" in msgs[0][0] and "恢复" in msgs[1][0]
 print('disk alarm and recovery queued')
