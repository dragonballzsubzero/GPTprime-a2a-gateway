"""Bounded row-coded matrix/vector work. The only remote input is a pinned public checkpoint."""
from array import array
import hashlib
import json
import math
import struct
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



SHA = "ef338360eb37525a2f73aa5e0b8d2ea83f8ed6c5f372974d39a976306c37a7d0"
K, STRIPES, HEIGHT, BATCH = 4, 8, 8, 4
N = K+1
CELLS = HEIGHT*BATCH
ALL = set(range(N*STRIPES))
TOL = 0.00002


def matrix():
    raw = weights()
    if hashlib.sha256(raw).hexdigest() != SHA:
        raise ValueError("unexpected model bytes")
    # Read BF16 exactly, independently of host byte order.
    return [struct.unpack("<f",struct.pack("<I",n<<16))[0] for n, in struct.iter_unpack("<H",raw)]


def vectors(seed):
    if type(seed)!=int or not 0<=seed<65536:
        raise ValueError("invalid vector family")
    return [[((i*(17+2*j)+7+11*j+seed*(j+1))%31-15)/16 for i in range(WIDTH)]
            for j in range(BATCH)]


def assigned(lane):
    if type(lane)!=int or not 0<=lane<N:
        raise ValueError("bad lane")
    # Rotate redundancy so no fast worker only computes parity.
    return [stripe*N+(lane+stripe)%N for stripe in range(STRIPES)]


def tile(w, number):
    if type(number)!=int or number not in ALL or len(w)!=WIDTH*ROWS:
        raise ValueError("bad tile")
    stripe, channel=divmod(number,N)
    span=HEIGHT*WIDTH
    base=stripe*K*span
    if channel<K:
        return w[base+channel*span:base+(channel+1)*span]
    return [sum(w[base+j*span+i] for j in range(K)) for i in range(span)]


def cpu(values,x):
    if len(values)!=HEIGHT*WIDTH:
        raise ValueError("bad shape")
    return [sum(v*y for v,y in zip(values[i:i+WIDTH],vec))
            for i in range(0,len(values),WIDTH) for vec in x]


def reference(w,x):
    # Unsplit matrix, accurate sums. This code does not use the tile generator.
    if len(w)!=WIDTH*ROWS or len(x)!=BATCH or any(len(v)!=WIDTH for v in x):
        raise ValueError("bad reference shape")
    return [math.fsum(a*b for a,b in zip(w[s:s+WIDTH],v))
            for s in range(0,len(w),WIDTH) for v in x]


def expected(ref,number):
    stripe,ch=divmod(number,N)
    offset=stripe*K*CELLS
    if ch==K:
        return [math.fsum(ref[offset+i+j*CELLS] for j in range(K)) for i in range(CELLS)]
    return ref[offset+ch*CELLS:offset+(ch+1)*CELLS]


def error(data,check,tolerance=TOL):
    if not isinstance(data,list) or len(data)!=len(check) or not data:
        raise ValueError("incomplete")
    if any(type(v) not in (float,int) or not math.isfinite(v) for v in data):
        raise ValueError("invalid score")
    worst=max(abs(a-b) for a,b in zip(data,check))
    if not math.isfinite(worst) or worst>tolerance:
        raise ValueError("score mismatch")
    return worst


def validate(ref,number,data):
    if type(number)!=int or number not in ALL:
        raise ValueError("unknown tile")
    return error(data,expected(ref,number))


def decode(pieces,ref):
    if len(ref)!=ROWS*BATCH:
        raise ValueError("invalid reference")
    for n,y in pieces.items():
        validate(ref,n,y)
    final=[]
    repaired=[]
    for stripe in range(STRIPES):
        base=stripe*N
        missing=[c for c in range(K) if base+c not in pieces]
        if len(missing)>1 or (missing and base+K not in pieces):
            raise ValueError("insufficient coverage")
        for ch in range(K):
            if ch in missing:
                data=[pieces[base+K][i]-math.fsum(pieces[base+c][i] for c in range(K) if c!=ch)
                      for i in range(CELLS)]
                repaired.append(base+ch)
            else:
                data=pieces[base+ch]
            final.extend(data)
    worst=error(final,ref,TOL)
    digest=hashlib.sha256(struct.pack("<%dd"%len(final),*final)).hexdigest()
    return dict(outputs=len(final),repaired=repaired,max_abs=worst,sha256=digest),final


def f32(items):
    buf=array("f",items)
    if sys.byteorder!="little":
        buf.byteswap()
    return buf.tobytes()
