"""Integer product for the Linux ARM64 job. Encoded inputs only."""
import struct
import sys

words=struct.unpack("<11840i",sys.stdin.buffer.read())
x,w=words[:11520],words[11520:]
rows=[x[i:i+32] for i in range(0,len(x),32)]
centers=[w[i:i+32] for i in range(0,len(w),32)]
scores=[sum(a*b for a,b in zip(r,c)) for r in rows for c in centers]
sys.stdout.buffer.write(struct.pack("<3600i",*scores))
