"""Public, deterministic nearest-centroid test for the gateway worker protocol."""
import base64
import csv
import gzip
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import struct
import sys
import zlib

RAW_SHA = "09f66e6debdee2cd2b5ae59e0d6abbb73fc2b0e0185d2e1957e9ebb51e23aa22"
POINTS = [1, 2, 3, 4, 5]
BACKENDS = ["native", "python", "metal", "node-x64", "node-arm64"]


def digest(x):
    return hashlib.sha256(x).hexdigest()


def blob(rows):
    flat = [v for row in rows for v in row]
    return struct.pack("<"+"i"*len(flat),*flat)


def seal(d):
    return base64.b64encode(zlib.compress(json.dumps(d,separators=(",",":")).encode(),9)).decode()


def fixture():
    path = metadata.distribution("scikit-learn").locate_file("sklearn/datasets/data/digits.csv.gz")
    source = Path(path).read_bytes()
    if digest(source)!=RAW_SHA:
        raise ValueError("unrecognized dataset")
    rows = [[int(x) for x in row] for row in csv.reader(gzip.decompress(source).decode().splitlines())]
    if len(rows)!=1797 or any(len(r)!=65 or min(r)<0 or max(r)>16 or r[-1]>9 for r in rows):
        raise ValueError("digits shape")
    test = rows[::5]
    train = [r for i,r in enumerate(rows) if i%5]
    centers = []
    for label in range(10):
        subset = [r[:-1] for r in train if r[-1]==label]
        n = len(subset)
        centers.append([(16*sum(col)+n//2)//n for col in zip(*subset)])
    x = [[16*v for v in row[:-1]] for row in test]
    weights = [[2*m for m in center] for center in centers]
    bias = [-sum(v*v for v in center) for center in centers]
    # Independent squared distances. Add ||x||² to omit the common input term.
    scores = [[sum(a*a-(a-b)**2 for a,b in zip(row,center)) for center in centers] for row in x]
    labels = [r[-1] for r in test]
    predictions = [max(range(10),key=lambda j:r[j]) for r in scores]
    return x,weights,bias,labels,scores,sum(p==v for p,v in zip(predictions,labels))


def make(run):
    x,w,bias,labels,scores,hits = fixture()
    ref = dict(run=run,sha=digest(blob(scores)),bias=bias,labels=labels,correct=hits,
               classes=10,rows=len(x),source=RAW_SHA,requests=[])
    outputs={}
    for k,z in enumerate(POINTS):
        lhs = [[a+z*b for a,b in zip(r[:32],r[32:])] for r in x]
        rhs = [[b+z*a for a,b in zip(r[:32],r[32:])] for r in w]
        raw = blob(lhs)+blob(rhs)
        inp = digest(raw)
        ref["requests"].append(inp)
        outputs[f"worker{k}"] = seal(dict(run=run,rank=k,z=z,backend=BACKENDS[k],
            input=inp,blob=base64.b64encode(raw).decode()))
    outputs["reference"]=seal(ref)
    return outputs,ref


def main():
    data,ref = make(os.environ["RUN_KEY"])
    print("TRAIN",1437,"TEST",360,"CORRECT",ref["correct"],"SCORE_SHA256",ref["sha"])
    if max(map(len,data.values()))>30000:
        raise ValueError("packet too large")
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as out:
        for k,v in data.items():
            print(f"{k}={v}",file=out)


if __name__=="__main__":
    main()
