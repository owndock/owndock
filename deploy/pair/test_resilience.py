import unittest,time,tempfile,sqlite3,os,json
from unittest.mock import patch, Mock
from pathlib import Path
import peer_pitr,resilience,recovery,cloud_jobs,online

class Resilience(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir,os.getcwd())
        os.chdir(tmp.name)
        self.now=int(time.time())
        self.key='a'*32
        self.row=dict(source='shop',id=self.key,node='peer',engine='mongo',state='running',expires=self.now+600)
    def test_peer_extension(self):
        cid='b'*64
        docker=Mock(side_effect=lambda *a:cid.encode() if a[0]=='ps' else json.dumps([dict(Id=cid,Name='/od-recovery-'+self.key,HostConfig=dict(NetworkMode='none'),State=dict(Status='running'),Config=dict(Labels={peer_pitr.LABEL:self.key,peer_pitr.OWNER:'mongo',peer_pitr.TTL:str(self.now+600)}))]).encode())
        with patch.object(peer_pitr,'RENEWALS','receipts'),patch.object(peer_pitr,'open',side_effect=lambda path,*a:open('lock' if path.startswith('/run/') else path,*a)):
            meta=dict(id=self.key,op='renew',previous=self.now+600,expires=self.now+87000)
            for _ in range(2):self.assertEqual(peer_pitr.operate(meta,None,docker,None),'running')
            self.assertEqual(peer_pitr.query(docker,self.key)[2],meta['expires'])
            with self.assertRaises(ValueError):peer_pitr.operate(dict(meta,expires=self.now+600+7*86400),None,docker,None)
    def test_renew_job(self):
        data=dict(instances=[self.row])
        jobs=[]
        with patch.object(recovery,'load',return_value=data),patch.object(recovery,'save'),patch.object(cloud_jobs,'save'),patch.object(recovery.dispatch,'instance',return_value='running') as rpc:
            req=dict(action='db_renew',snapshot=self.key,target=self.now+600,name='shop',actor='a',retention_days=7)
            cloud_jobs.execute(jobs,req)
            self.assertEqual(jobs[0]['state'],'ok')
            self.assertEqual(self.row['expires'],self.now+600+604800)
            with self.assertRaises(ValueError):recovery.manage(data,req)
            rpc.assert_called_once()
    def test_reminder(self):
        w=Mock()
        con=sqlite3.connect(':memory:')
        self.addCleanup(con.close)
        w.sql=con.execute
        w.sql('create table seen(id text primary key,state text)')
        for delta in (87000,80000,79000,1500,1200,-1):
            now=self.row['expires']-delta
            resilience.remind(w,dict(updated=now,recovery=dict(instances=[self.row])),now)
        self.assertEqual(w.notify.call_count,2)
    def test_weekly(self):
        cfg=dict(shop=dict(engine='mongo',scheduled=True))
        jobs=[dict(action='db_backup',started=self.now,state='ok',snapshot='a'*64,source='shop',engine='mongo')]
        task=resilience.due(jobs,cfg,self.now)
        self.assertEqual(task['snapshot'],'a'*64)
        jobs.insert(0,dict(task,source='shop',state='ok',started=self.now))
        self.assertIsNone(resilience.due(jobs,cfg,self.now+604799))
        self.assertTrue(resilience.due(jobs,cfg,self.now+604800))
    def test_no_unapproved_upgrade(self):
        with patch.object(online,'STATE',Path('state')),patch.object(online,'idle') as idle:
            Path('state').write_text(json.dumps(dict(state='ready',digest='a'*64)))
            with self.assertRaises(ValueError):online.run('b'*64)
            idle.assert_not_called()
