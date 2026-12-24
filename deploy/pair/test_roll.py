"""Exercise the handoff script in a temporary tree without any host operations."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Handoff(unittest.TestCase):
    def simulate(self, case):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = Path(__file__).with_name('roll-api.sh').read_text()
            for path in ('/opt/owndock-control','/run/od-api-roll','/var/lib/owndock-control','/proc'):
                script = script.replace(path, tmp)
            for pid, name in [('123', 'server'), ('456', 'server.pitr-stage')]:
                (root / pid).mkdir()
                (root / name).write_text(pid)
                os.link(root / name, root / pid / 'exe')
            (root / 'meminfo').write_text('MemAvailable: 600000 kB')
            if case == 'busy':
                (root / 'cloud-claim').touch()
            mocks = """
mv(){ if test "$1" = "-T"; then shift; fi; command mv "$@"; }
flock(){ :; }
sleep(){ :; }
ss(){ case "$*" in *18443*) printf 'stream1\\nstream2\\n';; *) echo '0 0 idle';; esac; }
systemctl(){
 case "$*" in
 *NRestarts*) echo 0;;
 *od-api-bridge*) echo 456;;
 *MainPID*) echo 123;;
 restart*) cat server >>restarts;;
 esac
}
nft(){
 case "$1 $2" in
 'list table') test -e redirect;;
 'list chain') echo 'packets 2';;
 'delete table') mv redirect removed;;
 *) cat >redirect;;
 esac
}
curl(){
 case "$*" in
 *projects*) echo 401;;
 *18081*version*) echo 456;;
 *127.0.0.2*version*)
   if test "$CASE" = failure && test -e restarts; then echo wrong; else cat server; fi;;
 *version*) echo 456;;
 esac
}
"""
            result = subprocess.run(['/bin/bash','-c',mocks+script,'test','apply'],cwd=tmp,
                                    env=dict(os.environ,CASE=case),capture_output=True,timeout=10)
            self.assertEqual(result.returncode == 0, case == 'success', result.stderr)
            self.assertFalse((root/'redirect').exists())
            self.assertEqual((root/'server').read_text(), '456' if case=='success' else '123')
            if case == 'busy':
                self.assertFalse((root/'restarts').exists())
            else:
                self.assertEqual((root/'restarts').read_text(), '456123' if case=='failure' else '456')

    def test_handoff(self):
        for case in ('busy','failure','success'):
            with self.subTest(case=case):
                self.simulate(case)
