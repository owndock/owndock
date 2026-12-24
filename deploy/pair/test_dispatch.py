import unittest,json,io,time
from unittest.mock import patch
import dispatch,guard,cloud_jobs,cloud_ops,peer_restore

class DispatchTests(unittest.TestCase):
    def test_capacity(self):
        cfg=dict(org='org',peer='b',control='a')
        h=dict(online=True,memory_bytes=980*guard.MIB,disk_bytes=guard.DISK,updated=100)
        report=dict(organization_id='org',hosts={'b':h})
        def choose(t=100,org='org'):return dispatch.eligible(cfg,report,org,'mongo',t)
        self.assertTrue(choose())
        self.assertFalse(choose(131))
        self.assertFalse(choose(99))
        self.assertFalse(choose(org='other'))
        h['memory_bytes']=959*guard.MIB
        with self.assertRaises(guard.Denied):choose()

    def test_no_double_submission(self):
        job=dict(action='db_backup',snapshot='a'*64,engine='postgres',source='db',started=int(time.time()),state='ok')
        jobs=[job]
        with patch.object(dispatch,'choose',return_value='peer'),patch.object(cloud_jobs,'save'),patch.object(guard,'admit'),patch.object(dispatch.native_db,'sources',return_value={'db':job}),patch.object(dispatch.native_db,'process',side_effect=TimeoutError) as process:
            cloud_jobs.execute(jobs,dict(action='db_restore',actor='timer',name='db',snapshot=job['snapshot']))
        process.assert_called_once()
        self.assertIs(process.call_args[1]['validator'],dispatch.remote)
        self.assertEqual(jobs[0]['state'],'failed')
        self.assertIn('duration_ms',jobs[0])
        self.assertEqual(cloud_ops.drill_rows(jobs,[]),jobs[:1])

    def test_reject_unsafe_inputs(self):
        for size,name in [(0,'demo'),(2**30+1,'demo'),(1,'a;')]:
            with self.assertRaises(ValueError):
                peer_restore.receive(io.BytesIO(json.dumps(dict(size=size,database=name,engine='postgres')).encode()+b'\n'))

    def test_history_bound(self):
        rows=[dict(action='restore',started=i) for i in range(400)]
        result=cloud_ops.drill_rows(rows,[])
        self.assertEqual((len(result),result[0]['started']),(200,399))

    def test_wait_only_before_submission(self):
        cfg=dict(org='org',peer='peer',control='control')
        h=dict(memory_bytes=950*guard.MIB,disk_bytes=guard.DISK,online=True,updated=100)
        def report(memory):
            return json.dumps(dict(organization_id='org',hosts={'peer':dict(h,memory_bytes=memory*guard.MIB)}))
        with patch.object(dispatch.Path,'read_text',side_effect=[json.dumps(cfg),report(950),report(980)]),patch.object(dispatch.time,'sleep') as wait,patch.object(dispatch.time,'time',return_value=100):
            self.assertEqual(dispatch.choose('org','mongo'),'peer')
            wait.assert_called_once_with(12)
