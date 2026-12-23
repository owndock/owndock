import unittest
from unittest.mock import patch
from placement import Placement

class PlacementTest(unittest.TestCase):
    def setUp(self):
        image='sha256:'+'1'*64
        self.config=dict(name='demo',port=18880,container_port=8080,health='/',
                         local=image,aliyun=image,relay=image)

    def test_reject_unpinned(self):
        with self.assertRaises(ValueError):
            Placement(dict(self.config,aliyun='latest'))

    def test_reconcile_and_cleanup(self):
        service=Placement(self.config)
        with patch('placement.Listener'),patch('placement.subprocess.Popen') as ssh, \
             patch('placement.time.sleep'),patch('placement.healthy',side_effect=[True,True,True,False,True]), \
             patch.object(service,'container') as container:
            ssh.return_value.poll.return_value=None
            self.assertEqual(service.reconcile(2)['state'],'running')
            self.assertEqual(service.listener.ports,(18881,18882))
            self.assertEqual(service.reconcile(2)['state'],'degraded')
            self.assertEqual(service.listener.ports,(18881,))
            self.assertTrue(service.reconcile(1)['local'])
            container.assert_any_call('aliyun',False)
            self.assertEqual(service.reconcile(0)['state'],'stopped')
            container.assert_any_call('local',False)
            self.assertIsNone(service.listener)
            ssh.return_value.terminate.assert_called_once()

if __name__=='__main__':
    unittest.main()
