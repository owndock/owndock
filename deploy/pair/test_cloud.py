import importlib.util,io,json,os,tarfile,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import cloud_jobs

spec=importlib.util.spec_from_file_location('restore_set',Path(__file__).with_name('restore-set.py'))
restore=importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)

class CloudTests(unittest.TestCase):
    def test_reject_untrusted_paths(self):
        for name in ['../x','/absolute','data.tar/../../file']:
            with tempfile.TemporaryDirectory() as tmp:
                work=Path(tmp)
                with tarfile.open(str(work/'bundle'),'w') as archive:
                    archive.addfile(tarfile.TarInfo(name))
                with self.assertRaises(ValueError):
                    restore.unpack(work/'bundle',work)

    def test_owner_scope_and_fixed_actions(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(cloud_jobs,'execute') as execute:
            old=os.getcwd()
            try:
                os.chdir(tmp)
                Path('ops').mkdir()
                for org,action in [('other','backup'),('org','exec'),('org','backup')]:
                    Path('ops/request.json').write_text(json.dumps(dict(organization_id=org,actor='a'*32,action=action)))
                    cloud_jobs.poll([], 'org')
                execute.assert_called_once()
                self.assertEqual(execute.call_args[0][1]['action'],'backup')
            finally:
                os.chdir(old)

    def test_historical_snapshot_uses_its_own_digest(self):
        jobs=[dict(snapshot='b'*64,action='backup',state='ok',stamp='20261201T000000Z',size=4)]
        with patch.object(cloud_jobs.guard,'admit'),patch.object(cloud_jobs,'save'),patch.object(cloud_jobs.subprocess,'run') as run:
            cloud_jobs.execute(jobs,dict(actor='timer',action='restore',snapshot='b'*64))
            self.assertEqual(run.call_args[0][0][-3:],['20261201T000000Z','b'*64,'historical'])
            self.assertEqual(jobs[0]['state'],'ok')

class FreshnessTests(unittest.TestCase):
    def test_probe_completed_during_update(self):
        import cloud_ops
        with patch.object(cloud_ops.time,'time',return_value=104):
            self.assertTrue(cloud_ops.fresh_sample(103,30))
            self.assertFalse(cloud_ops.fresh_sample(105,30))
            self.assertFalse(cloud_ops.fresh_sample(73,30))
