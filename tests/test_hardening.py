import os, tempfile, unittest
from pathlib import Path
from aetherbot.hardening import load_dotenv, redact, risk_scan, write_json_summary

class HardeningTests(unittest.TestCase):
    def test_redact(self):
        s='Bearer abc sk-123456789 ghp_ABCDEFGHIJ github_pat_ABCDE_123'
        r=redact(s)
        self.assertNotIn('abc', r)
        self.assertNotIn('sk-123456789', r)
        self.assertNotIn('ghp_ABCDEFGHIJ', r)

    def test_load_dotenv_no_override(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'.env'; p.write_text('A=1\nB=2\n')
            os.environ['A']='keep'; os.environ.pop('B',None)
            try:
                load_dotenv(p)
                self.assertEqual(os.environ['A'],'keep')
                self.assertEqual(os.environ['B'],'2')
            finally:
                os.environ.pop('B',None)

    def test_risk_scan(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.py'; p.write_text('eval("1")\n')
            f=risk_scan([p])
            self.assertTrue(any(x['label']=='eval' for x in f))

    def test_write_json_summary(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'s.json'
            write_json_summary(p, {'ok':True})
            self.assertTrue(p.exists())

if __name__=='__main__':
    unittest.main()
