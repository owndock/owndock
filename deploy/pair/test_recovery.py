import tempfile,unittest,time
from pathlib import Path
from unittest.mock import patch
import recovery as r

class RecoveryTests(unittest.TestCase):
    def test_wrong_owner_or_time(self):
        row=dict(id='a'*32,source='shop',start=10,end=20,expires=time.time()+60)
        data=dict(windows=[row],instances=[])
        for source,target in [('other',12),('shop',9),('shop',21),('shop',True)]:
            with self.assertRaises((ValueError,StopIteration)):
                r.manage(data,dict(action='db_replay',name=source,snapshot=row['id'],target=target))

    def test_reject_unrelated_instance(self):
        row=dict(id='a'*32,source='shop',cid='1'*64)
        data=dict(instances=[row])
        with patch.object(r.db,'docker',return_value=b'[{"Id":"other"}]') as docker:
            with self.assertRaises(ValueError):
                r.manage(data,dict(action='db_delete',name='shop',snapshot=row['id']))
            self.assertEqual(docker.call_count,1)

    def test_retention(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(r,'ROOT',Path(tmp)),patch.object(r.db,'sources',return_value={}):
            data=dict(windows=[],instances=[],errors={})
            for key,delta in [('a',-100),('b',100)]:
                row=dict(source='shop',id=key*32,expires=time.time()+delta)
                (r.ROOT/'shop'/row['id']).mkdir(parents=True)
                data['windows'].append(row)
            r.tick(data)
            self.assertEqual([x['id'] for x in data['windows']],['b'*32])
            self.assertFalse((r.ROOT/'shop'/('a'*32)).exists())

    def test_disable_preserves_completed_windows(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(r,'ROOT',Path(tmp)),patch.object(r.db,'sources',return_value={'shop':{'continuous':False}}):
            folder=r.ROOT/'shop'
            key='a'*32
            done='b'*32
            (folder/key).mkdir(parents=True)
            (folder/done).mkdir()
            r.write(folder/'active',dict(base=key))
            data=dict(instances=[],windows=[dict(source='shop',id=done,expires=time.time()+60)],errors={'shop':1})
            r.tick(data)
            self.assertFalse((folder/key).exists())
            self.assertFalse((folder/'active').exists())
            self.assertTrue((folder/done).is_dir())
            self.assertEqual(data['errors'],{})
