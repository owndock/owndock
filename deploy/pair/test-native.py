import os,sys,tempfile,uuid,secrets,subprocess,shutil
from pathlib import Path
import native_db as n
n.RESTIC=os.environ['RESTIC_BIN']
n.PEER=['ssh','-T','-o','StrictHostKeyChecking=yes','root@'+os.environ['TEST_VAULT'],'runuser -u od-peer -- env SSH_ORIGINAL_COMMAND=']
orig=n.run
def run(args,**kwargs):
    if args[0]=='ssh':
        args=args[:-2]+[args[-2]+args[-1]+' /usr/local/bin/od-control-store']
    try:return orig(args,**kwargs)
    except subprocess.CalledProcessError:
        raise
n.run=run
os.umask(0o077)
with tempfile.TemporaryDirectory() as td:
    os.chdir(td)
    n.KEY=str(Path(td)/'key')
    Path(n.KEY).write_text(secrets.token_hex(32))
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
            cfg=dict(container=name,database='demo',engine=engine,user='postgres')
            job=dict(source='demo-'+engine)
            n.process(job,cfg,replay=False)
            print('offsite',job,flush=True)
            result=dict(source=job['source'])
            original=n.docker
            def inspect(*args,**kw):
                if args[:2]==('rm','-fv'):
                    cmd={'mysql':['mysql','-uroot','-BN','od_recovery','-e','SELECT id FROM orders'],
                         'postgres':['psql','-U','postgres','-At','od_recovery','-c','SELECT id FROM orders'],
                         'mongo':['mongosh','--quiet','--eval','print(db.getSiblingDB("demo").orders.findOne()._id)']}[engine]
                    try:assert original('exec',args[2],*cmd).strip()==b'42'
                    finally:original(*args,**kw)
                    return
                return original(*args,**kw)
            n.docker=inspect
            try:n.process(result,cfg,job)
            finally:n.docker=original
            assert result['records']==1
            print('replay',result,flush=True)
        finally:n.docker('rm','-fv',cid)
