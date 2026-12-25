import unittest,tempfile,os
from unittest.mock import patch
import guard as g,cloud_jobs,db_plan

class GuardTests(unittest.TestCase):
    def test_limits(self):
        g.check(608*g.MIB,g.DISK,224)
        for mem,disk in ((607*g.MIB,g.DISK),(608*g.MIB,g.DISK-1)):
            with self.assertRaises(g.Denied):g.check(mem,disk,224)

    def test_serialized_and_cleanup(self):
        with tempfile.TemporaryDirectory() as d,patch.object(g,'available',return_value=700*g.MIB):
            old=os.getcwd()
            try:
                os.chdir(d)
                with g.admit('archive'):
                    with self.assertRaisesRegex(g.Denied,'busy'):
                        with g.admit('backup'):self.fail()
                    with g.admit('db_delete'):pass
                with g.admit('db_replay','postgres'):pass
                with self.assertRaisesRegex(g.Denied,'low_memory'):
                    with g.admit('db_replay','mysql'):self.fail()
                jobs=[]
                with patch.object(g,'available',return_value=1),patch.object(cloud_jobs,'save'),patch.object(cloud_jobs.subprocess,'check_output') as spawn:
                    cloud_jobs.execute(jobs,dict(action='backup',actor='timer'))
                    spawn.assert_not_called()
                    self.assertEqual(jobs[0]['state'],'blocked_low_memory')
            finally:os.chdir(old)

    def test_retry(self):
        jobs=[dict(source='a',action='db_backup',actor='timer',started=14400,state='blocked_busy')]
        cfg=dict(hour=4,scheduled=True)
        self.assertFalse(db_plan.due('a',cfg,jobs,15299))
        self.assertTrue(db_plan.due('a',cfg,jobs,15300))

class CapacityEvents(unittest.TestCase):
    def test_warning_and_recovery(self):
        import cloud_events,cloud_ops,sqlite3,importlib.util,time
        from pathlib import Path
        spec=importlib.util.spec_from_file_location('worker',Path(__file__).parent.parent/'ops-worker.py')
        worker=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(worker)
        with sqlite3.connect(':memory:') as conn:
            worker.sql=conn.execute
            conn.executescript('create table probes(name text primary key, failures integer);create table queue(message text);')
            sample=dict(memory_bytes=g.MIB*500,disk_bytes=g.DISK,updated=int(time.time()),online=True)
            hosts={'a':sample,'b':dict(sample,memory_bytes=g.MIB*383)}
            for _ in range(5):cloud_events.capacity_events(worker,dict(probes=cloud_ops.capacity_checks(hosts)))
            self.assertEqual(conn.execute('select count(*) from queue').fetchone()[0],1)
            hosts['b']=sample
            cloud_events.capacity_events(worker,dict(probes=cloud_ops.capacity_checks(hosts)))
            self.assertEqual(conn.execute('select count(*) from queue').fetchone()[0],2)
            self.assertTrue(cloud_ops.capacity_checks({'a':sample})['Memory reserve'])

    def test_wait_only_before_start(self):
        with patch.object(g,'admit',side_effect=[g.Denied('low_memory'),g.contextlib.nullcontext()]) as enter,patch.object(g.time,'sleep') as pause:
            with self.assertRaisesRegex(g.Denied,'busy'):
                with g.admission('remote_restore'):
                    raise g.Denied('busy')
            self.assertEqual(enter.call_count,2)
            pause.assert_called_once_with(12)

class StorageInspection(unittest.TestCase):
    def test_inodes_and_capacity(self):
        import cloud_ops
        from types import SimpleNamespace
        fs=SimpleNamespace(f_bavail=524288,f_frsize=4096,f_files=100,f_favail=5)
        with patch.object(cloud_ops.os,'statvfs',return_value=fs):
            self.assertEqual(cloud_ops.storage_checks('.'),{'Control storage':0,'Free inodes':0})
            fs.f_favail=4
            self.assertEqual(cloud_ops.storage_checks('.')['Free inodes'],3)
            fs.f_bavail-=1
            fs.f_files=0
            self.assertEqual(cloud_ops.storage_checks('.'),{'Control storage':3})
        with patch.object(cloud_ops.os,'statvfs',side_effect=OSError):
            self.assertEqual(cloud_ops.storage_checks('.'),{'Control storage':3})

class BridgeAdmission(unittest.TestCase):
    def test_compact_budget_requires_hard_cap(self):
        import online
        with patch.dict(os.environ,OWNDOCK_COMPACT_HANDOFF='0'):
            self.assertEqual(online.bridge_budget(),180)
        with patch.dict(os.environ,OWNDOCK_COMPACT_HANDOFF='1'),patch.object(online.subprocess,'check_output') as limit:
            limit.return_value=b'171966464'
            with self.assertRaises(ValueError):online.bridge_budget()
            limit.return_value=b'117440512'
            self.assertEqual(online.bridge_budget(),128)
            with self.assertRaises(g.Denied):g.check(511*g.MIB,g.DISK,online.bridge_budget())
            g.check(512*g.MIB,g.DISK,online.bridge_budget())

    def test_small_handoff_requires_88_mib_limit(self):
        import online
        with patch.dict(os.environ,OWNDOCK_COMPACT_HANDOFF='small'),patch.object(online.subprocess,'check_output') as limit:
            limit.return_value=b'117440512'
            with self.assertRaises(ValueError):online.bridge_budget()
            limit.return_value=b'92274688'
            self.assertEqual(online.bridge_budget(),104)
            with self.assertRaises(g.Denied):g.check(487*g.MIB,g.DISK,online.bridge_budget())
            g.check(488*g.MIB,g.DISK,online.bridge_budget())
