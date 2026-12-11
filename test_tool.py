# Created and owned by Shoukhin.
import unittest
from tool import audit
def l(i,a=8000,b=8000,address="*",proto="tcp",family=4,host="a"):
    return dict(id=i,host=host,protocol=proto,family=family,address=address,first=a,last=b)
def run(*items):return audit({"listeners":list(items)})
class Tests(unittest.TestCase):
    def test_wildcard(self):
        r=run(l("a",8000,8010),l("b",8005,8020,address="x"))
        self.assertEqual(r["conflict_count"],1);self.assertEqual(r["findings"][0]["first"],8005);self.assertEqual(r["findings"][0]["last"],8010)
    def test_distinct_scope(self):self.assertTrue(run(l("a",address="x"),l("b",address="y"))["passed"])
    def test_same_scope(self):self.assertFalse(run(l("a",address="x"),l("b",address="x"))["passed"])
    def test_protocol_family_host(self):
        for item in (l("b",proto="udp"),l("b",family=6),l("b",host="b")):self.assertTrue(run(l("a"),item)["passed"])
    def test_touching(self):
        self.assertFalse(run(l("a",1,2),l("b",2,3))["passed"])
        self.assertTrue(run(l("a",1,2),l("b",3,4))["passed"])
    def test_triple(self):self.assertEqual(run(l("a"),l("b"),l("c"))["conflict_count"],3)
    def test_bound(self):
        r=run(*(l(str(i)) for i in range(143)))
        self.assertEqual(r["conflict_count"],10153);self.assertEqual(len(r["findings"]),10000);self.assertTrue(r["findings_truncated"])
    def test_invalid(self):
        for items in ([l("a",0,1)],[l("a",2,1)],[l("a",family=True)],[l("a",proto="any")],[l("a"),l("a")]):
            with self.assertRaises(ValueError):run(*items)
