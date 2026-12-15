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
# SHA256 of the exact public ranges independently read across CPU architectures.
EXPECTED = {
    "embed_tokens": "bad813da36f0a1c67b6a5fd63addd0b5ae9bc46406014f01efbab8ac367fe623",
    "header32": "aed5e95aca181e3d9b674c3b35e407802131a1d600b6c8053abf366434d77a68",
    "header33": "721c835acbb994608958f9fef6ba853090d12232b6893021d867ab59c1b70f7c",
    "indexer.index_qk_proj": "8dd87ae538bf1fe0cae21a2a53cfef155436868853ce03aad2205ed75dc6f827",
    "indexer.k_layernorm": "4506eb960b460bdc1193ef112b201741c77c671b2966fbde7be02c3a4348409e",
    "indexer.q_layernorm": "e6046a37787157514b726fb06f1fef14fb647de004a42468497761f03c3ca4b0",
    "k_norm": "251eee2f28665739187c035d0f89e9c5b4968e3983b0f0be8ec060c78ea97590",
    "k_proj": "e75f30d3261af3b9f6fad0fe695744098e2c0f76e4e180971f3e793f2cdf4625",
    "o_proj": "3814b79ed55f1444c977372888e7a6dd91064337c3ec27fd08685fe765a7b91b",
    "q_norm": "7afb73a0517d77eedeff76b130e50aaed31421b5f26ab65a9a1ffc78c1e14a66",
    "q_proj": "1342b29226a7ccd410913d056f73b97de6d534767ee2c097414789423823be30",
    "v_proj": "757d33050cab867fe2f15d17f273148f3c78772ab15014833df6133af2b39913"
}
digests = {}


def record(name, raw):
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED[name]:
        raise ValueError("pinned range mismatch")
    digests[name] = digest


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
    record(f"header{file}", buf[:8 + size])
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
    record(key, raw)
    data = (np.frombuffer(raw, "<u2").astype("<u4") << 16).view("<f4").reshape(shape)
    if not np.isfinite(data).all():
        raise ValueError("bad weights")
    return data


def manifest():
    return hashlib.sha256(json.dumps(digests, sort_keys=True).encode()).hexdigest()
