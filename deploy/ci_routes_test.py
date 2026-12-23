import unittest
from unittest.mock import patch
from ci_routes import endpoint, resolve


class RouteTest(unittest.TestCase):
    def test_scope_required(self):
        rule = dict.fromkeys(['organization_id','project_id','application_id','environment_id','local','aliyun'],'a'*32)
        with self.assertRaises(ValueError):
            resolve(None,rule)
        rule['aliyun']='b'*32
        rule['project_id']=''
        with self.assertRaises(ValueError):
            resolve(None,rule)

    def test_network_and_digest(self):
        spec=dict(labels={'deployment_id':'1'*32},port=8080,image='pinned')
        ns='/var/run/docker/netns/0123456789ab'
        for ref,mode,ok in [('pinned','bridge',True),('pinned','host',False),
                            ('pinned','container:abc',False),('other','bridge',False)]:
            with patch('ci_routes.subprocess.check_output',side_effect=['f'*64,f'{ref} {ns} {mode}']):
                self.assertEqual(bool(endpoint(0,spec)),ok)

class PoolTest(unittest.TestCase):
    def test_change_weights_and_expire(self):
        from ci_routes import Pool
        p=Pool()
        p.update([('a',[],3),('b',[],1)])
        self.assertEqual([p.pick()[0][0] for _ in range(4)].count('a'),3)
        p.update([('b',[],1)])
        self.assertEqual(p.pick(),[('b',[])])
        p.expiry=0
        self.assertIsNone(p.pick())

    def test_reject_bad_health(self):
        from ci_routes import probe
        import sys
        for code in (200,500):
            program=f'import sys; sys.stdout.buffer.write(b"\\x01"); sys.stdout.flush(); sys.stdin.readline();print("HTTP/1.0 {code} X",flush=True)'
            self.assertEqual(probe([sys.executable,'-c',program],'/ok'),code==200)
