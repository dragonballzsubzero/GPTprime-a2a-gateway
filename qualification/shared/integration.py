"""A finite GitHub integration test. No serving, background workers or user data."""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import time
import fabric as f


def run_id():
    return ".".join(os.environ[k] for k in ("GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_SHA"))


def pack(lane,raw):
    prefix=run_id()+"."+str(lane)+"."+f.SHA
    return hashlib.sha256(prefix.encode()+raw).hexdigest()+"."+base64.b64encode(raw).decode()


def unpack(lane,blob):
    if len(blob)>6000:
        raise ValueError("oversize")
    raw=base64.b64decode(blob.split(".",1)[1],validate=True)
    if pack(lane,raw)!=blob or len(raw)!=16+8*f.STRIPES*f.CELLS:
        raise ValueError("unexpected worker receipt")
    a,b=struct.unpack_from("<QQ",raw)
    if b<a:
        raise ValueError("clock")
    values=struct.unpack_from("<256d",raw,16)
    return {n:list(values[i*f.CELLS:(i+1)*f.CELLS]) for i,n in enumerate(f.assigned(lane))},(a,b)


def produce(lane):
    start=time.time_ns()
    w=f.matrix()
    x=f.vectors(0)
    numbers=f.assigned(lane)
    t=time.perf_counter()
    if lane==4:
        Path("rows.f32").write_bytes(b"".join(f.f32(f.tile(w,i)) for i in numbers))
        Path("inputs.f32").write_bytes(b"".join(map(f.f32,x)))
        subprocess.run(["xcrun","swift","project.swift"],check=True)
        out=struct.unpack("<256f",Path("out.f32").read_bytes())
    else:
        out=[v for n in numbers for v in f.cpu(f.tile(w,n),x)]
    end=time.time_ns()
    print("WORKER",json.dumps(dict(lane=lane,os=platform.system(),arch=platform.machine(),
        tiles=numbers,output=len(out),source=f.SHA,begin_ns=start,end_ns=end,
        execution_ms=round((time.perf_counter()-t)*1000,2))),flush=True)
    packet=pack(lane,struct.pack("<QQ256d",start,end,*out))
    unpack(lane,packet)
    with open(os.environ["GITHUB_OUTPUT"],"a") as out:
        print("packet="+packet,file=out)


def verify():
    w=f.matrix()
    ref=f.reference(w,f.vectors(0))
    lanes={}
    times=[]
    for lane in range(f.N):
        blob=os.environ.get("L"+str(lane),"")
        if not blob:
            continue
        shard,span=unpack(lane,blob)
        for n,y in shard.items():
            f.validate(ref,n,y)
        lanes[lane]=shard
        times.append(span)
    print("AVAILABLE",sorted(lanes))
    if len(lanes)<f.K:
        raise RuntimeError("insufficient receipts")
    # These timestamps cover I/O and calculation and depend on worker clock agreement.
    overlap=max(sum(a<=t<b for a,b in times) for t,_ in times)
    print("PEAK_JOB_WINDOWS",overlap)
    def combine(excluded):
        return {n:v for i,x in lanes.items() if i not in excluded for n,v in x.items()}
    stats,full=f.decode(combine([]),ref)
    print("COMBINED",json.dumps(stats))
    if len(lanes)==f.N:
        for i in lanes:
            stats,_=f.decode(combine([i]),ref)
            print("DROPPED",i,json.dumps(stats))
    # A genuine two-lane omission cannot be decoded. Request just the minimum missing tiles.
    parts=combine(sorted(lanes)[:len(lanes)-3])
    try:
        f.decode(parts,ref)
        raise AssertionError("incomplete result published")
    except ValueError:
        pass
    extra=[]
    for stripe in range(f.STRIPES):
        missing=[n for n in range(stripe*f.N,(stripe+1)*f.N) if n not in parts]
        for n in missing[:-1]:
            parts[n]=f.cpu(f.tile(w,n),f.vectors(0))
            extra.append(n)
    stats,_=f.decode(parts,ref)
    print("REASSIGNED",extra,json.dumps(stats))
    bad=combine([])
    n=min(bad)
    bad[n]=list(bad[n])
    bad[n][0]+=1
    try:
        f.decode(bad,ref)
        raise AssertionError("bad score published")
    except ValueError:
        print("CORRUPTION_REJECTED")
    print("PASS",len(lanes),"lanes",len(full),"outputs")


if __name__=="__main__":
    if sys.argv[1]=="verify":
        verify()
    else:
        produce(int(sys.argv[1]))
