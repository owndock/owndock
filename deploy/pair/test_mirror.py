import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('mirror', Path(__file__).with_name('mirror-pull.py'))
mirror = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mirror)


class MirrorPublication(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.live = Path('mirror-copy')
        self.live.mkdir()
        (self.live / 'config').write_bytes(b'original')
        self.stage = Path('stage')
        self.stage.mkdir()
        self.pin = hashlib.sha256(b'point').hexdigest()
        self.manifest = f'{self.pin} online\nconfig\nsnapshots/{self.pin}'.encode()

    def test_bad_object_does_not_replace_live(self):
        with patch.object(subprocess, 'check_output', return_value=self.manifest), patch.object(subprocess, 'run'):
            with self.assertRaisesRegex(ValueError, 'object mismatch'):
                mirror.sync(self.stage)
        self.assertEqual((self.live / 'config').read_bytes(), b'original')
        self.assertFalse((self.live / 'snapshots').exists())

    def test_no_missing_fenced_point(self):
        (self.live / 'snapshots').mkdir()
        (self.live / 'snapshots' / self.pin).write_bytes(b'point')
        meta = ('[{"id":"'+self.pin+'","tags":["online"]}]').encode()
        with patch.dict(os.environ), patch.object(mirror.sys, 'argv', ['mirror']), patch.object(
            subprocess, 'check_output', side_effect=[self.manifest, meta, b'[{"id":"old"}]']
        ):
            with self.assertRaisesRegex(ValueError, 'missing fenced'):
                mirror.sync(self.stage)
        self.assertEqual((self.live / 'config').read_bytes(), b'original')
