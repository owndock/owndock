import os
from pathlib import Path
import tempfile
import unittest
import subprocess
import routes


class Link(unittest.TestCase):
    def test_isolation(self):
        self.assertNotEqual(routes.link_options(3100), routes.link_options(9090))
        for port in (20990,19610):
            self.assertIn('/run/od-link-%d.sock'%port, routes.link_options(port))
        self.assertFalse(routes.link_options(20701).strip())
        self.assertFalse(routes.link_options(20992).strip())
        with self.assertRaises(ValueError):
            routes.link_options('3100\n')

    def test_cleanup_selection(self):
        with tempfile.TemporaryDirectory() as d:
            ctl = Path(d)/'systemctl'
            ctl.write_text("""#!/bin/bash
if [[ $1 == list-units ]]; then
  for unit in od-link-19090 od-cloud-agent owndock-pair-link other; do
    echo "$unit@4-127.0.0.1:19090-127.0.0.1:40000.service loaded failed failed"
  done
  echo 'od-link-1@1-127.0.0.1:1-127.0.0.1:1.service loaded active running'
  echo 'owndock-control.service loaded failed failed'
else
  echo "$@" >>calls
fi
""")
            ctl.chmod(0o700)
            for flag in ('--dry-run','--apply'):
                subprocess.run(['bash',str(Path(__file__).resolve().with_name('od-link-gc')),flag],
                               env=dict(os.environ,PATH=d+':'+os.environ['PATH']),cwd=d,check=True)
                if flag=='--dry-run':
                    self.assertFalse((Path(d)/'calls').exists())
            args=(Path(d)/'calls').read_text().split()
            self.assertEqual([a.split('@')[0] for a in args],
                             ['reset-failed','od-link-19090','od-cloud-agent','owndock-pair-link'])

    def test_git_probes(self):
        from unittest.mock import patch
        import cloud_ops
        with patch.object(cloud_ops,'Path') as path:
            env=path.return_value
            env.is_file.return_value=False
            self.assertEqual(cloud_ops.ref_checks(),{})
            env.is_file.return_value=True
            env.read_text.return_value='OWNDOCK_WORKER_SOURCE_ID=r'
            self.assertEqual(cloud_ops.ref_checks(),{'Git primary':(19846,'/ref',403)})
            env.read_text.return_value+='\nOWNDOCK_WORKER_REF_STANDBY=1'
            self.assertEqual(cloud_ops.ref_checks()['Git standby'],(19847,'/ref',403))

class CapacityLink(unittest.TestCase):
    def test_read_only_fallback(self):
        from unittest.mock import patch
        import sys
        with patch.object(sys,"path",[str(Path(__file__).resolve().parent.parent)]+sys.path):
            import cloud_capacity
        for exc in (subprocess.TimeoutExpired('ssh',4),subprocess.CalledProcessError(255,'ssh')):
            with patch.object(subprocess,'check_output',side_effect=[exc,b'ok']) as call:
                self.assertEqual(cloud_capacity.read_capacity(),b'ok')
                first,second=[c[0][0] for c in call.call_args_list]
                self.assertEqual(first[2],'/run/od-capacity-link/peer')
                self.assertEqual(second[2],'none')
                self.assertEqual(first[3:],second[3:])
                self.assertEqual(first[-1],'capacity')
