"""Exercise the actual backup verifier without touching the active installation."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


class ControlArchive(unittest.TestCase):
    def test_pinned_database_stream(self):
        script = Path(__file__).with_name('control-backup').read_text()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'fixture'
            archive.mkdir()
            (archive / 'db.gz').write_bytes(__import__('gzip').compress(b'fixture'))
            for name in ['services.tar', 'registries.tar']:
                subprocess.run(['tar', '-cf', str(archive / name), '-T', '/dev/null'], check=True)
            script = script.replace('cd /var/lib/owndock-control', 'cd "$PWD"').replace(
                '/var/lib/owndock-control/backup.', './backup.').replace('flock -n 9', ':').replace(
                'if [[ ${1:-} == stream-db ]]; then', '''
peer(){ cat package; }
r(){ if [[ $1 == restore ]]; then cp -R fixture "$4"; fi; }
if [[ ${1:-} == stream-db ]]; then''')
            (root / 'repo').mkdir()
            subprocess.run(['tar', '-cf', 'package', 'repo'], cwd=root, check=True)
            digest = hashlib.sha256((root / 'package').read_bytes()).hexdigest()
            def read(pin):
                return subprocess.run(['bash', '-c', script, 'verify', 'stream-db',
                                       '20261201T000000Z', pin], cwd=root, capture_output=True)
            self.assertEqual(read(digest).stdout, (archive / 'db.gz').read_bytes())
            self.assertNotEqual(read('0'*64).returncode, 0)
            (archive / 'oplog.sha256').write_text('0'*64+'  db.gz'+chr(10))
            bad = read(digest)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b'')

    def test_verified_receipt_pinned_and_monotonic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            script=Path(__file__).with_name('control-store').read_text().replace(
                'cd /var/lib/owndock-vault','cd "$PWD"').replace('flock -w 90 9',':').replace('mv -T ','mv ')
            def mark(stamp,pin):
                return subprocess.run(['bash','-c',script],env=dict(__import__('os').environ,
                    SSH_ORIGINAL_COMMAND='verified-'+stamp+'-'+pin),cwd=tmp,capture_output=True)
            earlier='20260101T000000Z'
            latest='20260102T000000Z'
            for name in (earlier,latest):
                (root/(name+'.tar')).write_bytes(b'test')
            pin=hashlib.sha256(b'test').hexdigest()
            self.assertNotEqual(mark(latest,'0'*64).returncode,0)
            self.assertEqual(mark(latest,pin).returncode,0)
            self.assertNotEqual(mark(earlier,pin).returncode,0)
            self.assertEqual((root/'verified.receipt').read_text().strip(),latest+' '+pin)
