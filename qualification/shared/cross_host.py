"""One finite online integration test for the deployed projection UI. No resident CI process."""
import hashlib
import json
import os
import platform
import struct
import sys
import time
from urllib.request import Request, build_opener, HTTPRedirectHandler

import fabric as f

ORIGIN="https://spahooni-rowpool-v112.hf.space"
END=0.0


class FixedOrigin(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise RuntimeError("unexpected redirect")


def api(path,**fields):
    if path not in ("/create","/join","/work","/status","/start","/return","/report"):
        raise ValueError()
    if time.monotonic()>END:
        raise TimeoutError("bounded integration window closed")
    if path!="/create":
        fields.update(room=os.environ["ROOM"],token=os.environ["ROLE_TOKEN"])
    req=Request(ORIGIN+path,headers={"Content-Type":"application/json"},
                data=json.dumps(fields).encode())
    with build_opener(FixedOrigin).open(req,timeout=12) as r:
        raw=r.read(65537)
        if len(raw)>65536:
            raise ValueError("oversized receipt")
        return json.loads(raw)


def setup():
    d=api("/create")
    with open(os.environ["GITHUB_OUTPUT"],"a") as out:
        for key in ("room","admin","join"):
            if len(d[key])!=48 or not all(k in "0123456789abcdef" for k in d[key]):
                raise ValueError("unexpected capability")
            print(key+"="+d[key],file=out)
    print("Created isolated test room. No invitation printed.")


def wait_for(test,seconds=90,pause=1.0):
    stop=min(END,time.monotonic()+seconds)
    while time.monotonic()<stop:
        status=api("/status")
        if test(status):
            return status
        time.sleep(pause)
    raise TimeoutError("test barrier")


def client(role):
    if role not in ("host","peer","leave"):
        raise ValueError("unknown role")
    # The participant independently verifies public model bytes. Coordinator sends
    # ticket numbers only. No remote program or user-specific workload is received.
    w=f.matrix()
    x=f.vectors(0)
    reference=f.reference(w,x)
    ident=api("/join",kind="CPU")["worker"]
    if role=="host":
        wait_for(lambda s:len(s["workers"])==3)
        api("/start",mode="direct",share=False)
    else:
        wait_for(lambda s:s["state"]=="running")
    first=api("/work",worker=ident)
    claim=first["work"]
    if not claim:
        raise ValueError("no first assignment")
    print("CONNECTED",role,platform.system(),platform.machine(),"first_tile",claim["number"],flush=True)
    wait_for(lambda s:s["peak_leases"]>=3,5,0.18)
    if role=="leave":
        print("WITHDRAWN",claim["number"],"without returning a result")
        return
    packet=first
    accepted=[]
    while packet["status"]["state"]=="running" and time.monotonic()<END:
        claim=packet["work"]
        if not claim:
            time.sleep(0.25)
            packet=api("/work",worker=ident)
            continue
        n=claim["number"]
        if type(n)!=int or n not in f.ALL or not isinstance(claim["ticket"],str) or len(claim["ticket"])!=48:
            raise ValueError("invalid claim")
        y=f.cpu(f.tile(w,n),x)
        packet=api("/return",worker=ident,ticket=claim["ticket"],number=n,values=y)
        accepted.append(n)
    report=api("/report")
    if (report["state"]!="verified" or report["count"]!=32 or report["peak_leases"]!=3
            or (report["expired"]+report["retired"])!=1 or len(report["result"]["repaired"])!=1 or report["rejected"]
            or report["parity"]!=1 or len(report["workers"])!=3 or not accepted
            or sum(one["tiles"]>0 for one in report["workers"])!=2 or report["source"]!=f.SHA):
        raise ValueError("unexpected recovery record")
    scores=report["scores"]
    worst=f.error(scores,reference)
    checksum=hashlib.sha256(struct.pack("<1024d",*scores)).hexdigest()
    if report["result"]["sha256"]!=checksum:
        raise ValueError("checksum changed")
    print("LIVE_CHECK",json.dumps(dict(role=role,tiles=accepted,sha256=checksum,outputs=len(scores),
            max_abs=worst,peak_leases=report["peak_leases"],elapsed_ms=report["elapsed_ms"],
            rejected=report["rejected"],hedged=report["hedged"],retired=report["retired"],expired=report["expired"],repaired=report["result"]["repaired"])))


if __name__=="__main__":
    END=time.monotonic()+120
    if sys.argv[1]=="setup":
        setup()
    else:
        client(sys.argv[1])
