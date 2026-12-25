import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Reclaim(unittest.TestCase):
    def test_expired_resources_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = Path(__file__).with_name('od-reclaim').read_text()
            script = script.replace('/run/owndock-reclaim.lock', str(base/'lock'))
            for name, content in {
                'flock': 'exit 0',
                'date': 'case "$2" in old) echo 1;; *) echo 900000;; esac',
                'docker': '''
case "$*" in
  "ps -aq --no-trunc --filter status=exited --filter label=net.owndock.disposable=true") echo "old mounted active fresh";;
  inspect*old) echo "exited no old 0";;
  inspect*mounted) echo "exited no old 1";;
  inspect*active) echo "running no old 0";;
  inspect*fresh) echo "exited no recent 0";;
  "image ls"*"label=net.owndock.disposable=true"*) printf '%s\\n' 'owndock-disposable:qa-test abc' 'owndock-disposable:qa-used def' 'db:latest db';;
  "image inspect"*qa-test) echo "abc old 1 0";;
  "image inspect"*qa-used) echo "def old 1 0";;
  "ps -aq --filter ancestor=abc") ;;
  "ps -aq --filter ancestor=def") echo active;;
  "rm "*|"image rm "*) echo "$*" >>removed;;
  *) exit 9;;
esac''',
            }.items():
                path = base/name
                path.write_text('#!/bin/bash\n'+content)
                path.chmod(0o700)
            for limit, code in [('1', 0), ('0', 2), ('101', 2), ('-1', 2)]:
                run = subprocess.run(['bash','-c',script,'reclaim','--dry-run'], cwd=tmp,
                                     env=dict(os.environ, PATH=tmp+':'+os.environ['PATH'],
                                              OWNDOCK_RECLAIM_LIMIT=limit), capture_output=True)
                self.assertEqual(run.returncode,code)
                if not code:
                    self.assertIn(b'candidates=1 limit=1',run.stdout)
                    self.assertNotIn(b'expired test image',run.stdout)
            for flag in ('--dry-run', '--apply'):
                subprocess.run(['bash','-c',script,'reclaim',flag], cwd=tmp,
                               env=dict(os.environ, PATH=tmp+':'+os.environ['PATH']),
                               check=True, capture_output=True)
                if flag=='--dry-run':
                    self.assertFalse((base/'removed').exists())
            self.assertEqual((base/'removed').read_text().splitlines(),
                             ['rm old','image rm --no-prune abc'])
