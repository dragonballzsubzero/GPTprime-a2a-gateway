"""A narrow integration test for the split GPT-OSS output projection."""
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
from urllib.request import Request, urlopen

REV = "6cee5e81ee83917806bbde320786a8fb61efebee"
URL = f"https://huggingface.co/openai/gpt-oss-20b/resolve/{REV}/model-00002-of-00002.safetensors"
SIZE = 4170342232
ROWS, WIDTH = 256, 2880


def block(start, length):
    end = start+length-1
    if start < 0 or end >= SIZE or length > 2**21:
        raise ValueError("bad range")
    request = Request(URL, headers={"Range": f"bytes={start}-{end}", "Accept-Encoding": "identity"})
    with urlopen(request, timeout=45) as response:
        if (response.status != 206 or response.headers.get("Content-Range") != f"bytes {start}-{end}/{SIZE}"
                or not response.geturl().startswith("https://")):
            raise ValueError("expected an exact HTTPS partial response")
        buf = response.read(length+1)
        if len(buf) != length:
            raise ValueError("short read")
        return buf


def weights():
    buf = block(0, 256*1024)
    n, = struct.unpack("<Q", buf[:8])
    if not 0 < n <= len(buf)-8:
        raise ValueError("invalid header")
    tensor = json.loads(buf[8:8+n])["lm_head.weight"]
    if tensor["dtype"] != "BF16" or tensor["shape"] != [201088, WIDTH]:
        raise ValueError(f"bad tensor {tensor['shape']} {tensor['dtype']}")
    start, end = tensor["data_offsets"]
    if end-start != 201088*WIDTH*2 or start < 0 or end+8+n > SIZE:
        raise ValueError("bad offsets")
    return block(8+n+start, ROWS*WIDTH*2)


def reference(w):
    row = struct.Struct("<2880H")
    lookup = [struct.unpack("<f", struct.pack("<I", j<<16))[0] for j in range(65536)]
    vec = [(17*i+7)%31-15 for i in range(WIDTH)]
    a, b, full = [], [], []
    for line in row.iter_unpack(w):
        terms = [lookup[z]*x/16 for z,x in zip(line,vec)]
        a.append(math.fsum(terms[:1440]))
        b.append(math.fsum(terms[1440:]))
        full.append(math.fsum(terms))
    return a, b, full


def receipt(token, digest):
    actual, encoded = token.split(".")
    if actual != digest:
        raise ValueError("inconsistent source")
    values = struct.unpack("<256f", base64.b64decode(encoded, validate=True))
    if not all(map(math.isfinite, values)):
        raise ValueError("bad result")
    return values


def check(name, values, target):
    if len(values) != ROWS or len(target) != ROWS:
        raise ValueError("incomplete")
    worst = max(abs(x-y) for x,y in zip(values,target))
    if not all(math.isclose(x,y,rel_tol=2e-5,abs_tol=2e-5) for x,y in zip(values,target)):
        raise ValueError(f"{name} disagreed at tolerance, worst = {worst}")
    print("VERIFIED", name, len(target), "max_abs", worst)


def run(action):
    raw = weights()
    digest = hashlib.sha256(raw).hexdigest()
    print("ROWS_SHA256", digest)
    if action in ("left","right"):
        Path("rows.bin").write_bytes(raw)
        subprocess.run(["swift", "slice.swift", "0" if action=="left" else "1440"],check=True)
        data = Path("result.bin").read_bytes()
        token = digest+"."+base64.b64encode(data).decode()
        receipt(token,digest)
        with open(os.environ["GITHUB_OUTPUT"],"a") as handle:
            print("partial="+token,file=handle)
    elif action == "verify":
        a,b,full = reference(raw)
        left = receipt(os.environ["LEFT"],digest)
        right = receipt(os.environ["RIGHT"],digest)
        check("left",left,a)
        check("right",right,b)
        for name,x,y in (("both-metal",left,right),("omit-left",a,right),("omit-right",left,b)):
            check(name,[u+v for u,v in zip(x,y)],full)
        try:
            receipt(os.environ["LEFT"][:-8],digest)
        except (ValueError,struct.error):
            print("REJECTED incomplete receipt")
        else:
            raise ValueError("truncated receipt accepted")
    else:
        raise ValueError("unknown job")


if __name__ == "__main__":
    run(sys.argv[1])
