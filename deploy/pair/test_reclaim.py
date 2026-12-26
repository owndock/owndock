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

    def test_rollback_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = Path(__file__).with_name('od-reclaim').read_text()
            script = script.replace('/run/owndock-reclaim.lock',str(base/'lock')).replace('/opt/owndock-control',tmp)
            for name,body in {'flock':'exit 0','docker':'exit 0',
                              'stat':'if [[ $2 == %u ]];then echo 0;else echo "0 1 1";fi'}.items():
                p=base/name
                p.write_text('#!/bin/bash\n'+body)
                p.chmod(0o700)
            files=[base/('server.before-2026010%dT000000Z-1'%i) for i in range(1,5)]
            for p in files+[base/'server']:
                p.touch(mode=0o700)
            (base/'server.before-20260106T000000Z-1').symlink_to(base/'server')
            for flag in ('--dry-run','--apply'):
                subprocess.run(['bash','-c',script,'reclaim',flag],cwd=tmp,
                               env=dict(os.environ,PATH=tmp+':'+os.environ['PATH']),
                               check=True,capture_output=True)
                self.assertEqual([p.exists() for p in files],[flag=='--dry-run']*2+[True,True])
                self.assertTrue((base/'server').exists())

    def test_staged_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = Path(__file__).with_name('od-reclaim').read_text()
            script = script.replace('/run/owndock-reclaim.lock',str(base/'lock')).replace('/opt/owndock-control',tmp)
            for name, body in {'docker':'exit 0','flock':'exit 0',
                               'stat':"""case "$2" in
                               %u) echo 0;;
                               %u:%a) echo 0:700;;
                               *) echo "0 1 1 3";;
                               esac"""}.items():
                f=base/name
                f.write_text('#!/bin/bash\n'+body)
                f.chmod(0o700)
            (base/'server').touch()
            backup=base/'server.before-20260101T000000Z-1'
            backup.write_text('old')
            backup.chmod(0o700)
            stages=[]
            for n in (8,9,10,11,12):
                f=base/('rc%d-stage'%n)/'server'
                f.parent.mkdir()
                f.write_text('new' if n==9 else 'old')
                f.chmod(0o700)
                stages.append(f)
            retained=stages[-1].parent/'server-before'
            retained.write_text('new')
            retained.chmod(0o700)
            for flag in ('--dry-run','--apply'):
                result=subprocess.run(['bash','-c',script,'reclaim',flag],cwd=tmp,
                    env=dict(os.environ,PATH=tmp+':'+os.environ['PATH']),capture_output=True,check=True)
                self.assertIn(b'candidate_bytes=6',result.stdout)
                self.assertEqual(stages[0].exists(),flag=='--dry-run')
                self.assertEqual(stages[1].exists(),flag=='--dry-run')
                self.assertTrue(all(p.exists() for p in stages[2:]+[backup,retained]))

class LastVerified(unittest.TestCase):
    def test_expired_verified_copy_survives_store(self):
        import io,tarfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            script=Path(__file__).with_name('control-store').read_text().replace('/var/lib/owndock-vault',tmp)
            script=script.replace('flock -w 90 9',':').replace('sha256sum','shasum -a 256')
            stamp='20200101T000000Z'
            keep=root/(stamp+'.tar')
            old=root/'20200102T000000Z.tar'
            for f in (keep,old):
                f.write_bytes(b'old')
                os.utime(f,(1,1))
            (root/'verified.receipt').write_text(stamp+' '+'a'*64+'\n')
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w') as t:t.addfile(tarfile.TarInfo('repo/config'))
            subprocess.run(['bash','-c',script],input=data.getvalue(),env=dict(os.environ,SSH_ORIGINAL_COMMAND='store'),check=True,capture_output=True)
            self.assertTrue(keep.exists())
            self.assertFalse(old.exists())
