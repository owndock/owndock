import unittest
from install import replace_peer_key


class PeerKeys(unittest.TestCase):
    def test_reinstall(self):
        stream = '/usr/local/bin/owndock-pair stream'
        export = '/usr/local/bin/owndock-pair-export'
        keys = replace_peer_key('', stream, 'ssh-ed25519 AA')
        for port in (15098, 18443):
            keys = replace_peer_key(keys.decode(), f'/usr/bin/socat STDIO TCP4:127.0.0.1:{port}', 'ssh-ed25519 BB')
        for cmd in (export, stream, export):
            keys = replace_peer_key(keys.decode(), cmd, 'ssh-ed25519 CC')
        self.assertEqual(len(keys.splitlines()), 4)
        self.assertNotIn(b' AA', keys)
        self.assertEqual(keys.count(b'socat'), 2)
        with self.assertRaises(ValueError):
            replace_peer_key(keys.decode()+'ssh-ed25519 OTHER', stream, 'ssh-ed25519 DD')
