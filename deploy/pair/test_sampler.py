import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import guard

with patch.object(sys,'path',[str(Path(__file__).resolve().parent.parent)]+sys.path):
    import cloud_capacity as sampler

class Sampler(unittest.TestCase):
    def test_admission_floor(self):
        with patch.object(guard,'available',return_value=650),patch.object(guard.time,'time',return_value=100):
            for stamp,expected in [(84,350),(83,650),(101,650)]:
                report={'hosts':{'a':dict(updated=stamp,memory_bytes=350,online=True)}}
                with patch.object(Path,'read_text',side_effect=[json.dumps(report),'{"control":"a"}']):
                    self.assertEqual(guard.maintenance_capacity(),expected)

    def test_notifications(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
            name=str(Path(tmp)/'watch')
            sock.bind(name)
            sock.settimeout(1)
            with patch.dict(os.environ,NOTIFY_SOCKET=name):
                sampler.heartbeat()
                self.assertEqual(sock.recv(64),b'WATCHDOG=1')

    def test_disconnect_and_resume(self):
        sample='cpu  1 2 3 4 5 6 7 8\ncpu0 1\nMemAvailable: 100 kB\ndisk 1000\n'
        def frame(i):return sample.replace('cpu  1 ', 'cpu  %d '%i)
        def disconnected():
            yield 'control',frame(3)
            raise subprocess.TimeoutExpired('ssh',4)
        old=os.getcwd()
        with tempfile.TemporaryDirectory() as tmp, patch.object(sampler.os,'chown'),patch.object(sampler.grp,'getgrnam'):
            try:
                os.chdir(tmp)
                Path('cfg').write_text('{"org":"test","control":"a","peer":"b"}')
                with patch.object(sampler,'Path',side_effect=lambda x:Path('cfg' if x.startswith('/') else x)):
                    def both(i):return [('control',frame(i)),('peer',frame(i))]
                    for stream,expected in [(both(1),[]),(both(2),['a','b']),(disconnected(),['a']),
                                            (both(4),['a','b']),([('control',frame(5)),('peer','bad')],['a']),
                                            (both(1),[]),(both(2),['a','b'])]:
                        with patch.object(sampler,'collect',return_value=stream):
                            sampler.main()
                            self.assertEqual(sorted(json.loads(Path('cloud-capacity.json').read_text())['hosts']),expected)
            finally:
                os.chdir(old)
