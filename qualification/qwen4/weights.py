"""Fetch only named BF16 slices. No model repository code is executed."""
import hashlib
import json
import struct
import time
import urllib.request
from functools import lru_cache
import numpy as np

REV = "c93e56b88723044caa5fb44d752795e41f7a0cc8"
BASE = f"https://huggingface.co/Qwen/Qwen4-35B-A3B/resolve/{REV}/"
LENGTH = {32: 3983571640, 33: 1775812056}
SHAPES = {
    "embed_tokens": (32, 248320, 2048),
    "indexer.index_qk_proj": (32, 640, 2048),
    "indexer.q_layernorm": (33, 128),
    "indexer.k_layernorm": (33, 128),
    "q_proj": (32, 8192, 2048), "q_norm": (33, 256),
    "k_proj": (32, 512, 2048), "k_norm": (33, 256),
    "v_proj": (32, 512, 2048), "o_proj": (33, 2048, 4096),
}
digests = {}


def part(file, start, size):
    total = LENGTH[file]
    end = start + size - 1
    if start < 0 or end >= total or not 1 <= size <= 34_000_000:
        raise ValueError("range")
    url = BASE + f"model-{file:05d}-of-00033.safetensors"
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}", "Accept-Encoding": "identity"})
    for i in range(3):
        try:
            with urllib.request.urlopen(req, timeout=50) as reply:
                if (reply.status != 206 or reply.headers.get("Content-Range") != f"bytes {start}-{end}/{total}"
                        or not reply.geturl().startswith("https://")):
                    raise ValueError("bad partial response")
                data = reply.read(size + 1)
                if len(data) != size:
                    raise ValueError("truncated response")
                return data
        except OSError:
            if i == 2:
                raise
            time.sleep(2 + i)


@lru_cache(None)
def header(file):
    buf = part(file, 0, 512 * 1024)
    size, = struct.unpack_from("<Q", buf)
    if not 0 < size <= len(buf) - 8:
        raise ValueError("bad header")
    digests[f"header{file}"] = hashlib.sha256(buf[:8 + size]).hexdigest()
    return 8 + size, json.loads(buf[8:8 + size])


@lru_cache(None)
def load(key, count=None):
    file, *shape = SHAPES[key]
    base, index = header(file)
    name = "model.language_model." + ("" if key == "embed_tokens" else "layers.3.self_attn.") + key + ".weight"
    desc = index[name]
    start, end = desc["data_offsets"]
    if (desc["dtype"] != "BF16" or desc["shape"] != shape or end - start != 2 * np.prod(shape)
            or start < 0 or end + base > LENGTH[file]):
        raise ValueError((name, desc["dtype"], desc["shape"]))
    if count is not None:
        if key != "embed_tokens" or not 1 <= count <= 8192:
            raise ValueError("count")
        shape[0] = count
    raw = part(file, base + start, int(2 * np.prod(shape)))
    digests[key] = hashlib.sha256(raw).hexdigest()
    data = (np.frombuffer(raw, "<u2").astype("<u4") << 16).view("<f4").reshape(shape)
    if not np.isfinite(data).all():
        raise ValueError("bad weights")
    return data


def manifest():
    return hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()
