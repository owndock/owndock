import importlib.util
import json
import pathlib
import sqlite3
import tempfile
import unittest
import hashlib
from unittest.mock import patch
from audit_archive import write_archive

spec = importlib.util.spec_from_file_location('worker',pathlib.Path(__file__).with_name('ops-worker.py'))
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


class ArchiveTest(unittest.TestCase):
    def test_replay_and_corruption(self):
        org = 'a'*32
        key = hashlib.sha256(org.encode()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root/('ops-history-'+key+'.json')
            source.write_text('[{"request":"one"}]')
            def query(_):
                return [{'_id':'a','organization_id':org}]
            content = []
            def run(args,**kw):
                if 'backup' in args:
                    content.append(kw['stdin'].read())
                    return json.dumps({'snapshot_id':'b'*64}).encode()
                kw['stdout'].write(content[-1] if len(content)<3 else b'bad')
            def archive():
                return write_archive(root,org,query,[],run)
            self.assertEqual(archive()['count'],2)
            source.write_text('[{"request":"two"}]')
            self.assertEqual(archive()['count'],3)
            with self.assertRaises(ValueError):
                archive()
            self.assertEqual(content[1],content[2])

    def test_approval_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            worker.root = pathlib.Path(tmp)
            (worker.root/'enable-approval-notifications').touch()
            worker.conn = sqlite3.connect(':memory:')
            worker.sql = worker.conn.execute
            worker.conn.executescript('create table seen(id text primary key,state text);create table queue(message text);')
            b = dict(_id='b',status='queued',project_id='p',revision=dict(ref='main',commit_sha='1234'))
            with patch.object(worker,'query',return_value=[b]):
                worker.approvals('org')
                worker.approvals('org')
                b['approved_by']='owner'
                worker.approvals('org')
                worker.approvals('org')
                b['_id']='quick'
                worker.approvals('org')
            self.assertEqual(worker.sql('select count(*) from queue').fetchone()[0],3)
            worker.conn.close()


class ProtectedReplicaTest(unittest.TestCase):
    def test_policy_failure_never_publishes_verified_report(self):
        import audit_seal
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root/'enable-audit-seal').touch()
            org = 'a'*32
            content = []
            def run(cmd, **kw):
                if 'backup' in cmd:
                    content.append(kw['stdin'].read())
                    return json.dumps({'snapshot_id':'c'*64}).encode()
                kw['stdout'].write(content[-1])
            with patch.object(audit_seal,'seal',side_effect=ValueError('missing +i')):
                with self.assertRaises(ValueError):
                    write_archive(root,org,lambda _: [dict(_id='1',organization_id=org)],[],run)
            self.assertFalse(list(root.glob('audit-archive/*/status.json')))

    def test_reject_path_and_digest_before_remote_write(self):
        from audit_seal import identifier, seal
        with self.assertRaises(ValueError):
            identifier('../bad',6)
        with tempfile.TemporaryFile() as data:
            data.write(b'changed')
            with self.assertRaises(ValueError):
                seal(None,'a'*32,'b'*64,data,'0'*64,[],None)

    def test_restore_rejects_unexpected_files(self):
        import tarfile
        from audit_seal import restore
        with tempfile.TemporaryFile() as data:
            with tarfile.open(fileobj=data,mode='w') as t:
                t.addfile(tarfile.TarInfo('repo/../unexpected'))
            with self.assertRaises(ValueError):
                restore(data,None,[],None,None,None)
