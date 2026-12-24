import unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import segments as s

class SegmentTests(unittest.TestCase):
    def test_resume_only_confirmed(self):
        row=dict(parts=2,id='a'*32)
        with patch.object(s,'upload',side_effect=['a'*64,'b'*64,OSError()]):
            with self.assertRaises(OSError):s.sync(None,row,lambda:None)
        self.assertEqual(row['sent'],1)
        self.assertNotIn('published',row)
        with patch.object(s,'upload',return_value='c'*64) as upload,patch.object(s.db,'run',return_value=b'c'*64):
            s.sync(None,row,lambda:None)
            s.sync(None,row,lambda:None)
            upload.assert_called_once_with(None,row,2,'b'*64)
        self.assertEqual(row['published'],'c'*64)

    def test_corrupt_vault_never_published_locally(self):
        with tempfile.TemporaryDirectory() as td:
            dest=Path(td)/'verified'
            with self.assertRaisesRegex(ValueError,'wrong package'):
                s.recover('a'*64,dest,lambda pin,f:f.write(b'corrupt'))
            self.assertFalse(dest.exists())
