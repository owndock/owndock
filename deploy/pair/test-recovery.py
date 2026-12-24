import re
import os,sys,tempfile,uuid,time,subprocess
from pathlib import Path
import native_db as n
import pitr,recovery,json
os.umask(0o077)
with tempfile.TemporaryDirectory() as td:
    os.chdir(td)
    for engine in sys.argv[1:]:
        name='od-native-test-'+uuid.uuid4().hex[:10]
        print(engine,flush=True)
        image={'mysql':'mysql:8.4','postgres':'postgres:16-alpine','mongo':'mongo:7.0.43-jammy'}[engine]
        flags={'mysql':['-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes'],'postgres':['-e','POSTGRES_HOST_AUTH_METHOD=trust'],'mongo':[]}[engine]
        args=['mongod','--replSet','rs0','--bind_ip','127.0.0.1'] if engine=='mongo' else (['postgres','-c','wal_keep_size=128MB'] if engine=='postgres' else [])
        cid=n.docker('run','-d','--pull=never','--network','none','--memory=900m','--name',name,*flags,image,*args).decode().strip()
        try:
            def call(cmd):return n.docker('exec',name,'sh','-ec',cmd)
            if engine=='mysql':
                call('mkdir -p /run/secrets; echo "[client]" >/run/secrets/owndock.cnf; echo user=root >>/run/secrets/owndock.cnf; for i in $(seq 60);do mysql -h127.0.0.1 -uroot -e "CREATE DATABASE demo;CREATE TABLE demo.orders(id int primary key);INSERT INTO demo.orders VALUES (42)" && exit 0;sleep 1;done; exit 1')
            if engine=='postgres':
                call('for i in $(seq 60);do pg_isready -h 127.0.0.1 -U postgres && break;sleep 1;done; createdb -U postgres demo;psql -U postgres demo -c "CREATE TABLE orders(id int primary key);INSERT INTO orders VALUES (42)"')
            if engine=='mongo':
                call("""mkdir -p /run/secrets; echo 'uri: "mongodb://127.0.0.1:27017/?directConnection=true"' >/run/secrets/owndock.yaml; sleep 4; mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]});sleep(5000);db.getSiblingDB("demo").orders.insertOne({_id:42})'""")

            recovery.ROOT.mkdir(exist_ok=True)
            data=recovery.load()
            recovery.source=lambda name,cfg:json.loads(n.docker('inspect',cid))[0]
            cfg=dict(engine=engine,database='demo')
            recovery.rotate(data,engine,cfg,int(time.time()))
            def insert(i):
                cmd={'mysql':['mysql','-uroot','demo','-e','insert into orders values ('+str(i)+')'],
                     'postgres':['psql','-U','postgres','demo','-c','insert into orders values ('+str(i)+')'],
                     'mongo':['mongosh','--quiet','demo','--eval','db.orders.insertOne({_id:'+str(i)+'})']}[engine]
                pitr.exec_db(cid,*cmd)
            time.sleep(2)
            insert(43)
            time.sleep(2)
            recovery.rotate(data,engine,cfg,int(time.time())+310)
            time.sleep(2)
            insert(45)
            time.sleep(2)
            target=int(time.time())
            time.sleep(2)
            insert(44)
            time.sleep(2)
            recovery.rotate(data,engine,cfg,int(time.time())+310)
            window=data['windows'][0]
            assert window['parts']==2 and len(data['windows'])==1
            root=recovery.ROOT/engine/window['id']
            if os.getenv('OD_TEST_PEER'):
                import segments
                peer=os.environ['OD_TEST_PEER']
                if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',peer):raise ValueError('invalid SSH alias')
                script="""set -eu
umask 077
cd /var/lib/owndock-control
stage=$(mktemp -d "$PWD"/od-segments.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
tar xzf - -C "$stage"
cd "$stage"
PYTHONPATH=/opt/owndock-control python3 -B - <<'END'
import segments as s,json
from pathlib import Path
row=json.loads(Path('row').read_text())
row['expires']=row['end']+86400
s.sync(Path('chain'),row,lambda:None)
print('published',row['sent'],flush=True)
def fetch(pin,f):s.db.run(s.db.PEER+['db-fetch-'+pin],stdout=f)
s.recover(row['published'],Path('verified'),fetch)
print(Path('verified/window.json').read_text())
END
"""
                import shutil
                shutil.copytree(root,'chain')
                Path('row').write_text(json.dumps(window))
                with tempfile.TemporaryFile() as archive:
                    n.run(['tar','-czf','-','chain','row'],stdout=archive,env=dict(os.environ,COPYFILE_DISABLE='1'))
                    archive.seek(0)
                    receipt=n.run(['ssh','-o','StrictHostKeyChecking=yes','root@'+peer,script],stdin=archive).decode().splitlines()
                print('offsite',receipt[0],flush=True)
                Path('expected').mkdir()
                segments.assemble(root,2,Path('expected'))
                assert json.loads(Path('expected/window.json').read_text())==json.loads(receipt[-1])
                print('all recovered file digests match',flush=True)
                shutil.rmtree('chain')
                shutil.rmtree('expected')
            def check(c):
                cmd={'mysql':['mysql','-uroot','-BN','demo','-e','select group_concat(id order by id) from orders'],
                     'postgres':['psql','-U','postgres','-At','demo','-c',"select string_agg(id::text,',' order by id) from orders"],
                     'mongo':['mongosh','--quiet','demo','--eval','print(db.orders.find().sort({_id:1}).toArray().map(x=>x._id).join(","))']}[engine]
                values=pitr.exec_db(c,*cmd).strip()
                print(engine,values,flush=True)
                assert values==b'42,43,45'
                output=Path(td)/(engine+'.recovered')
                pitr.export_snapshot(engine,'demo',c,output)
                assert output.stat().st_size>0
                print('export verified',output.stat().st_size)
            key=recovery.manage(data,dict(action='db_replay',name=engine,snapshot=window['id'],target=target))
            restored=data['instances'][-1]['cid']
            try:
                check(restored)
                for action in ('db_stop','db_start'):
                    recovery.manage(data,dict(action=action,name=engine,snapshot=key))
                time.sleep(6)
                print('restarted',recovery.inspect(data['instances'][-1]))
                if engine=='postgres':print('restarted postgres',pitr.pg(restored,'select 1'))
            finally:recovery.manage(data,dict(action='db_delete',name=engine,snapshot=key))
            print('deleted',len(data['instances']))
        except subprocess.CalledProcessError as exc:
            print(exc.stderr[-500:] if exc.stderr else exc.stdout,flush=True)
            raise
        finally:n.docker('rm','-fv',cid)
