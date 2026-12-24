"""Opt-in Docker check with isolated, short-lived fixtures and a private test lock."""
import os, runpy, subprocess, tempfile, time, uuid
from unittest.mock import patch

import peer_pitr
import peer_restore


def check():
    prefix = 'od-recovery-'
    keys = [uuid.uuid4().hex for _ in range(2)]
    containers = []
    now = int(time.time())

    def docker(*args):
        # Only list containers created by this invocation.
        if args[0] == 'ps' and '--format' in args:
            args += ('--filter', 'label=owndock.expiry-test=' + keys[0])
        if args[0] == 'rm' and args[-1] not in containers:
            raise AssertionError('unexpected cleanup target')
        return subprocess.check_output(['docker', *args], timeout=20)

    with tempfile.TemporaryDirectory() as tmp:
        def lock(*args):
            return open(os.path.join(tmp, 'lock'), 'a')

        try:
            for key, deadline in zip(keys, (now - 1, now + 86400)):
                cid = docker('run', '-d', '--network=none', '--name', prefix + key,
                             '--label', 'owndock.expiry-test=' + keys[0],
                             '--label', peer_pitr.LABEL + '=' + key,
                             '--label', peer_pitr.OWNER + '=mongo',
                             '--label', peer_pitr.TTL + '=' + str(deadline),
                             '--pull=never', 'busybox:1.37.0', 'sleep', '120')
                containers.append(cid.decode().strip())
            with patch.object(peer_restore, 'docker', docker), patch.object(peer_pitr, 'open', lock):
                runpy.run_path(os.path.join(os.path.dirname(__file__), 'expire_pitr.py'))
            assert peer_pitr.query(docker, keys[0]) is None
            assert peer_pitr.query(docker, keys[1])[3] == 'running'
            print('Expired fixture removed, active fixture preserved')
        finally:
            for cid in containers:
                if cid in docker('ps', '-aq', '--no-trunc').decode().splitlines():
                    docker('rm', '-fv', cid)


if __name__ == '__main__':
    check()
