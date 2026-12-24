import io,json,tarfile,tempfile,unittest,time,os
from pathlib import Path
from unittest.mock import patch
import recovery,dispatch,peer_pitr,guard,cloud_jobs

class PairPITR(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        old=os.getcwd()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(os.chdir,old)
        os.chdir(self.tmp.name)
        self.key='a'*32
        self.req=dict(name='shop',action='db_replay',target=15,snapshot=self.key,node='peer',retention_days=30)
        self.data=dict(windows=[dict(id=self.key,source='shop',engine='mysql',expires=time.time()+500,start=10,end=20)],instances=[],errors={})
        path=recovery.ROOT/'shop'/self.key
        path.mkdir(parents=True)
        (path/'window.json').write_text(json.dumps(dict(engine='mysql',image='test')))
        save=patch.object(recovery,'save')
        self.addCleanup(save.stop)
        save.start()

    def test_retention_and_sticky(self):
        with patch.object(dispatch,'instance',side_effect=['running','exited','running','missing']) as rpc,patch.object(recovery.db,'docker') as docker:
            ident=recovery.manage(self.data,self.req)
            item=self.data['instances'][0]
            self.assertEqual(item['node'],'peer')
            self.assertAlmostEqual(item['expires']-time.time(),30*86400,delta=2)
            for action in ('db_stop','db_start','db_delete'):
                recovery.manage(self.data,dict(action=action,name='shop',snapshot=ident))
            self.assertFalse(self.data['instances'])
            self.assertEqual([c.args[0] for c in rpc.call_args_list],['create','stop','start','delete'])
            docker.assert_not_called()

    def test_deadline_across_engines(self):
        for engine in ('mysql','postgres','mongo'):
            self.data['windows'][0]['engine']=engine
            folder=recovery.ROOT/'shop'/self.key
            (folder/'window.json').write_text(json.dumps(dict(engine=engine,image='test')))
            for days in (1,7,14,30):
                with self.subTest(engine=engine,days=days),patch.object(dispatch,'instance',return_value='running') as rpc:
                    now=int(time.time())
                    with patch.object(time,'time',return_value=now):
                        recovery.manage(self.data,dict(self.req,retention_days=days))
                    self.assertEqual(self.data['instances'].pop()['expires'],now+days*86400)
                    self.assertEqual(rpc.call_args.args[-1],now+days*86400)

    def test_expire_only_at_deadline(self):
        from unittest.mock import MagicMock
        for state in ('running','exited'):
            with patch.object(peer_pitr,'query',return_value=('cid','mongo',100,state)),patch.object(peer_pitr,'open',side_effect=lambda *args:open('lock','a')):
                docker=MagicMock()
                with patch.object(time,'time',return_value=99):
                    with self.assertRaises(ValueError):peer_pitr.operate(dict(id=self.key,op='expire'),None,docker,None)
                docker.assert_not_called()
                with patch.object(time,'time',return_value=100):
                    peer_pitr.operate(dict(id=self.key,op='expire'),None,docker,None)
                docker.assert_called_once_with('rm','-fv','cid')

    def test_lost_response(self):
        with patch.object(dispatch,'instance',side_effect=[TimeoutError,TimeoutError,'running','exited','missing']) as rpc,patch.object(recovery.db,'sources',return_value={}):
            with self.assertRaises(TimeoutError):recovery.manage(self.data,self.req)
            row=self.data['instances'][0]
            recovery.tick(self.data)
            self.assertEqual(row['state'],'unknown')
            recovery.tick(self.data)
            self.assertEqual(row['state'],'running')
            row['expires']=0
            recovery.tick(self.data)
            self.assertFalse(self.data['instances'])
            self.assertEqual(rpc.call_args_list[-1].args,('delete',row['id']))

    def test_denied_and_invalid(self):
        with patch.object(dispatch,'instance',side_effect=guard.Denied('busy')) as rpc:
            for days in (True,-1,31,2):
                with self.assertRaises(ValueError):recovery.manage(self.data,dict(self.req,retention_days=days))
            rpc.assert_not_called()
            with self.assertRaises(guard.Denied):recovery.manage(self.data,self.req)
            self.assertFalse(self.data['instances'])

    def test_untrusted_archive(self):
        for name in ('../x','wal/../x','/tmp/x','base.sql'):
            stream=io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w') as tar:
                item=tarfile.TarInfo(name)
                if name=='base.sql':item.type=tarfile.SYMTYPE
                tar.addfile(item)
            stream.seek(0)
            with self.assertRaises(ValueError):peer_pitr.unpack(stream,'.','mysql')

    def test_owner_check(self):
        with patch.object(peer_pitr,'query',return_value=('cid','mysql',time.time()+86400,'running')),patch.object(peer_pitr,'open',side_effect=lambda *args:open('lock','a')),patch.object(peer_pitr.fcntl,'flock'):
            with self.assertRaises(ValueError):peer_pitr.operate(dict(id=self.key,op='expire'),None,None,None)

    def test_admit_on_owner(self):
        self.data['instances']=[dict(id=self.key,source='shop',engine='mysql',node='peer')]
        with patch.object(recovery,'load',return_value=self.data),patch.object(cloud_jobs,'save'),patch.object(recovery,'perform',return_value=self.key),patch.object(guard,'admit') as admit:
            jobs=[]
            cloud_jobs.execute(jobs,dict(action='db_start',name='shop',actor='a',snapshot=self.key,node='control'))
            admit.assert_called_once_with('remote_restore','mysql')
            self.assertEqual(jobs[0]['node'],'peer')
