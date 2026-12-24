import os,sys,tempfile,uuid,time,subprocess
from pathlib import Path
import native_db as n
import pitr
os.umask(0o077)
with tempfile.TemporaryDirectory() as td:
    os.chdir(td)
    for engine in sys.argv[1:]:
        name='od-native-test-'+uuid.uuid4().hex[:10]
        print(engine,flush=True)
        image={'mysql':'mysql:8.4','postgres':'postgres:16-alpine','mongo':'mongo:7.0.43-jammy'}[engine]
        flags={'mysql':['-e','MYSQL_ALLOW_EMPTY_PASSWORD=yes'],'postgres':['-e','POSTGRES_HOST_AUTH_METHOD=trust'],'mongo':[]}[engine]
        args=['mongod','--replSet','rs0','--bind_ip','127.0.0.1'] if engine=='mongo' else []
        cid=n.docker('run','-d','--pull=never','--network','none','--memory=900m','--name',name,*flags,image,*args).decode().strip()
        try:
            def call(cmd):return n.docker('exec',name,'sh','-ec',cmd)
            if engine=='mysql':
                call('mkdir -p /run/secrets; echo "[client]" >/run/secrets/owndock.cnf; echo user=root >>/run/secrets/owndock.cnf; for i in $(seq 60);do mysql -h127.0.0.1 -uroot -e "CREATE DATABASE demo;CREATE TABLE demo.orders(id int primary key);INSERT INTO demo.orders VALUES (42)" && exit 0;sleep 1;done; exit 1')
            if engine=='postgres':
                call('for i in $(seq 60);do pg_isready -h 127.0.0.1 -U postgres && break;sleep 1;done; createdb -U postgres demo;psql -U postgres demo -c "CREATE TABLE orders(id int primary key);INSERT INTO orders VALUES (42)"')
            if engine=='mongo':
                call("""mkdir -p /run/secrets; echo 'uri: "mongodb://127.0.0.1:27017/?directConnection=true"' >/run/secrets/owndock.yaml; sleep 4; mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]});sleep(5000);db.getSiblingDB("demo").orders.insertOne({_id:42})'""")

            root=Path(td)/engine
            info=pitr.begin(cid,engine,'demo',root)
            def insert(i):
                cmd={'mysql':['mysql','-uroot','demo','-e','insert into orders values ('+str(i)+')'],
                     'postgres':['psql','-U','postgres','demo','-c','insert into orders values ('+str(i)+')'],
                     'mongo':['mongosh','--quiet','demo','--eval','db.orders.insertOne({_id:'+str(i)+'})']}[engine]
                pitr.exec_db(cid,*cmd)
            time.sleep(2)
            insert(43)
            time.sleep(2)
            target=int(time.time())
            time.sleep(2)
            insert(44)
            time.sleep(2)
            pitr.finish(info,root)
            def check(c):
                cmd={'mysql':['mysql','-uroot','-BN','demo','-e','select group_concat(id order by id) from orders'],
                     'postgres':['psql','-U','postgres','-At','demo','-c',"select string_agg(id::text,',' order by id) from orders"],
                     'mongo':['mongosh','--quiet','demo','--eval','print(db.orders.find().sort({_id:1}).toArray().map(x=>x._id).join(","))']}[engine]
                values=pitr.exec_db(c,*cmd).strip()
                print(engine,values,flush=True)
                assert values==b'42,43'
                output=Path(td)/(engine+'.recovered')
                pitr.export_snapshot(engine,'demo',c,output)
                assert output.stat().st_size>0
                print('export verified',output.stat().st_size)
            pitr.replay(root,target,image,check)
        except subprocess.CalledProcessError as exc:
            print(exc.stderr[-500:] if exc.stderr else exc.stdout,flush=True)
            raise
        finally:n.docker('rm','-fv',cid)
