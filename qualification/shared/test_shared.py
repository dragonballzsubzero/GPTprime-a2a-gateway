"""Numerical and lease contract tests. No cloud, device or credentials required."""
from concurrent.futures import ThreadPoolExecutor
import math
import os
import unittest
from unittest.mock import patch

import fabric as f
from rooms import Room, key
from integration import pack, unpack


class Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref=[float((i*13)%39-19)/16 for i in range(1024)]
        cls.values={n:f.expected(cls.ref,n) for n in f.ALL}

    def setUp(self):
        self.now=0
        self.admin,self.join=key(),key()
        self.r=Room(self.ref,self.admin,self.join,clock=lambda:self.now)
        for worker in ("a","b","late"):
            self.r.add(worker,"CPU")

    def fill(self,who="b"):
        while self.r.state=="running":
            q=self.r.take(who)
            if not q:
                return
            self.r.submit(who,q["number"],q["ticket"],self.values[q["number"]])

    def test_all_one_worker_omissions(self):
        for lane in range(f.N):
            subset={n:v for n,v in self.values.items() if n not in f.assigned(lane)}
            stats,scores=f.decode(subset,self.ref)
            self.assertEqual(scores,self.ref)
            self.assertIn(len(stats["repaired"]),(6,7))

    def test_insufficient(self):
        p={n:v for n,v in self.values.items() if n not in [0,1]}
        with self.assertRaises(ValueError):
            f.decode(p,self.ref)
        with self.assertRaises(ValueError):
            self.r.report()

    def test_incorrect_rejected(self):
        for wrong in (True,None,math.nan,math.inf,-math.inf,12345,{},[]):
            with self.assertRaises(ValueError):
                f.validate(self.ref,0,[wrong]+self.values[0][1:])
        with self.assertRaises(ValueError):
            f.validate(self.ref,0,self.values[0][:-1])

    def test_binding(self):
        with patch.dict(os.environ,GITHUB_RUN_ID="100",GITHUB_RUN_ATTEMPT="1",GITHUB_SHA="abc"):
            packet=pack(0,bytes(2064))
            with self.assertRaises(ValueError):
                unpack(1,packet)
            os.environ["GITHUB_RUN_ATTEMPT"]="2"
            with self.assertRaises(ValueError):
                unpack(0,packet)

    def test_claim_exclusivity(self):
        self.r.start("direct",False)
        x=self.r.take("a")
        with self.assertRaises(BlockingIOError):
            self.r.take("a")
        with self.assertRaises(PermissionError):
            self.r.submit("b",x["number"],x["ticket"],self.values[x["number"]])
        self.r.submit("a",x["number"],x["ticket"],self.values[x["number"]])
        with self.assertRaises(PermissionError):
            self.r.submit("a",x["number"],x["ticket"],self.values[x["number"]])

    def test_lost_worker_early_spare(self):
        self.r.start("direct",False)
        slow=self.r.take("late")
        self.fill()
        self.assertEqual(len(self.r.scores),31)
        self.assertIsNone(self.r.take("b"))
        self.now=0.6
        self.fill()
        self.assertEqual(self.r.state,"verified")
        self.assertEqual(self.r.result["repaired"],[slow["number"]])
        self.assertEqual((self.r.hedged,self.r.retired,self.r.expired),(1,1,0))
        with self.assertRaises(PermissionError):
            self.r.submit("late",slow["number"],slow["ticket"],self.values[slow["number"]])

    def test_original_wins_race(self):
        self.r.start("direct",False)
        original=self.r.take("late")
        self.fill()
        self.now=1.0
        q=self.r.take("b")
        self.assertEqual(q["number"],4)
        self.r.submit("late",0,original["ticket"],self.values[0])
        self.assertEqual(self.r.state,"verified")
        self.assertEqual(self.r.result["repaired"],[])
        self.assertEqual(self.r.retired,1)

    def test_expiry_and_retry(self):
        self.r.start("recover",False)
        old=self.r.take("a")
        self.now=9
        self.fill()
        self.assertEqual(self.r.expired,1)
        self.assertTrue(self.r.state=="verified")
        self.assertIn(old["number"],self.r.scores)

    def test_stop_tampered_and_reassign(self):
        self.r.start("direct",False)
        claim=self.r.take("a")
        with self.assertRaises(ValueError):
            self.r.submit("a",claim["number"],claim["ticket"],[0.0]*32)
        self.fill()
        self.assertEqual(self.r.rejects,1)
        self.assertEqual(self.r.state,"verified")

    def test_multiworker_claims(self):
        self.r.start("direct",False)
        def pull(who):
            with self.r.lock:
                return self.r.take(who)["number"]
        with ThreadPoolExecutor(max_workers=3) as executor:
            self.assertEqual(len(set(executor.map(pull,["a","b","late"]))),3)
        self.assertEqual(self.r.peak,3)

    def test_authority_and_ttl(self):
        self.r.authorize(self.join)
        with self.assertRaises(PermissionError):
            self.r.authorize(self.join,admin=True)
        self.now=601
        with self.assertRaises(TimeoutError):
            self.r.authorize(self.admin)

    def test_local_full_projection(self):
        # Different input family from the hosted acceptance fixture.
        w=[((i*23+17)%67-33)/128 for i in range(f.ROWS*f.WIDTH)]
        x=f.vectors(12)
        ref=f.reference(w,x)
        partial={n:f.cpu(f.tile(w,n),x) for n in f.ALL if n not in f.assigned(2)}
        measured,decoded=f.decode(partial,ref)
        self.assertEqual(decoded,ref)
        self.assertEqual(measured["max_abs"],0)


if __name__=="__main__":
    unittest.main()
