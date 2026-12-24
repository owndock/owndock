import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_db as db


class NativeDatabaseTests(unittest.TestCase):
    def test_reject_non_innodb(self):
        with tempfile.TemporaryDirectory() as td, patch.object(db,'docker',side_effect=[b'image',b'1']) as cmd:
            with self.assertRaisesRegex(ValueError,'non-transactional'):
                db.dump(dict(engine='mysql',database='orders',container='source'),Path(td)/'dump')
            self.assertEqual(cmd.call_count,2)

    def test_wrong_snapshot_is_not_fetched(self):
        with patch.object(db,'run') as run:
            with self.assertRaises(ValueError):
                db.process(dict(source='one'),{},dict(snapshot='a'*64,source='two'))
            run.assert_not_called()

    def test_bad_remote_digest_is_rejected(self):
        with patch.object(db,'run') as run:
            with self.assertRaisesRegex(ValueError,'corrupt'):
                db.process(dict(source='one'),{},dict(snapshot='a'*64,source='one',size=2))
            self.assertEqual(run.call_count,1)

    def test_failed_replay_removes_only_new_container(self):
        calls=[]
        def docker(*args,**kw):
            calls.append(args)
            if args[0]=='run':return b'new-id'
            if 'pg_restore' in args:raise subprocess.CalledProcessError(1,args)
            return b''
        with tempfile.TemporaryDirectory() as td, patch.object(db,'docker',docker):
            path=Path(td)/'dump'
            path.touch()
            with self.assertRaises(subprocess.CalledProcessError):
                db.validate('postgres','example','image',path)
        self.assertEqual(calls[-1],('rm','-fv','new-id'))
        self.assertIn('none',calls[0])
