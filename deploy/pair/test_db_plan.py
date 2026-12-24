import os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import db_plan, native_db

class Plans(unittest.TestCase):
    def test_schedule(self):
        cfg=dict(hour=4,scheduled=True)
        self.assertFalse(db_plan.due('a',cfg,[],14399))
        self.assertTrue(db_plan.due('a',cfg,[],14400))
        jobs=[dict(source='a',action='db_backup',started=14400,actor='timer')]
        self.assertFalse(db_plan.due('a',cfg,jobs,14500))
        self.assertTrue(db_plan.due('a',cfg,jobs,14400+86400))
        self.assertFalse(db_plan.due('a',dict(cfg,scheduled=False),[],14400))

    def test_reject_invalid_policy_or_cross_org(self):
        cfg=dict(container='pg',engine='postgres',database='db',user='backup',scheduled=True,hour=3,days=7,version=0)
        with patch.object(native_db,'sources',return_value={}),patch.object(native_db,'docker',return_value=b'[{"Name":"/pg","State":{"Running":true},"Config":{"Labels":{}}}]'):
            for changes in ({'days':91},{'days':0},{'hour':24},{'version':1},{}):
                with self.assertRaises(ValueError):
                    db_plan.plan(dict(name='orders',plan=dict(cfg,**changes)),'abc')
