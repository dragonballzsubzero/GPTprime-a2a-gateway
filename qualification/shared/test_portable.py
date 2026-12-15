"""Offline acceptance coverage using a new temporary folder per case."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import portable_pool as p


class PortableTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root/'source.json'
        self.folder = self.root/'run'
        self.a = [[x,-x,32767] for x in range(35)]
        self.b = [[3,7],[2,4],[1,-32767]]
        p.save(self.src,dict(a=self.a,b=self.b))
        p.create(self.src,self.folder)

    def test_product_partial_group(self):
        p.work(self.folder)
        x=p.finish(self.src,self.folder,exact=True)
        self.assertEqual(x['c'],[[x+32767,3*x-32767**2] for x in range(35)])
        self.assertEqual(p.work(self.folder),[])

    def test_repair_real_exit(self):
        # A separate interpreter reserves two primary blocks and exits without results.
        args=[sys.executable,'-c',
              "from portable_pool import claim,Path;import sys,os;root=Path(sys.argv[1]);"
              "claim(root,0);claim(root,1);os._exit(23)",str(self.folder)]
        self.assertEqual(subprocess.run(args,cwd=Path(__file__).parent).returncode,23)
        p.work(self.folder)
        with self.assertRaises(ValueError):
            p.finish(self.src,self.folder)
        y=p.finish(self.src,self.folder,repair=True,exact=True)['receipt']
        self.assertEqual(y['recomputed'],[0])
        self.assertEqual(y['reconstructed'],[1])

    def test_drop_last(self):
        p.claim(self.folder,4)
        p.work(self.folder)
        self.assertEqual(p.finish(self.src,self.folder,exact=True)['receipt']['reconstructed'],[4])

    def test_invalid_or_replayed_work(self):
        p.work(self.folder)
        path=p.result(self.folder,0)
        r=p.read(path)
        r['c'][1][0]+=1
        path.write_bytes(p.encode(r))
        path2=p.result(self.folder,1)
        old=p.read(path2)
        old['run']="0"*32
        path2.write_bytes(p.encode(old))
        x=p.finish(self.src,self.folder,repair=True,exact=True)
        self.assertEqual(x['receipt']['rejected'],[0,1])

    def test_strict_origin(self):
        p.work(self.folder)
        other=self.root/'other.json'
        p.save(other,{'a':[[1]],'b':[[1]]})
        with self.assertRaises(ValueError):
            p.finish(other,self.folder)
        with self.assertRaises(FileExistsError):
            p.save(self.src,{})
        with self.assertRaises(FileExistsError):
            p.create(self.src,self.folder)

    def test_input_contract(self):
        for val in [True, -32768, 2.0, None]:
            with self.assertRaises(ValueError):
                p.shape([[val]],1,1,p.ENTRY)
        with self.assertRaises(ValueError):
            p.shape([[1,2],[3]],2,2,p.ENTRY)
        with self.assertRaises(ValueError):
            p.dims([2,4,0])

    def test_weight_corruption(self):
        (self.folder/'b.json').write_text(json.dumps([[4,3]]*3))
        with self.assertRaises(ValueError):
            p.work(self.folder)


if __name__=="__main__":
    unittest.main()
