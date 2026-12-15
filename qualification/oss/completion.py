"""Bounded, one-turn, final-channel GPT-OSS over loopback llama.cpp. No tools."""
import hashlib
import json
import os
import re
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

REV = "41e8a94d15d62070b36cf4553a0250717ecf46b8"
MODEL = "gpt-oss-20b-MXFP4.gguf"
DIGEST = "27cd6c432c7672cb812a92f611cf3ba7bbc35928262bb1e1253ff4ee6ae35901"
SIZE = 12109566624
ALIAS = "openai/gpt-oss-20b"
TAG = "b12977"


def check_file(path):
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_size != SIZE or hashlib.file_digest(f, "sha256").hexdigest() != DIGEST:
            raise ValueError("unverified checkpoint")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect")


def call(path, data=None, timeout=3):
    if path not in {"health", "completion", "tokenize", "v1/models"}:
        raise ValueError("unknown method")
    body = None if data is None else json.dumps(data).encode()
    req = Request("http://127.0.0.1:8031/" + path, data=body,
                  headers={"Content-Type": "application/json"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(req, timeout=timeout) as f:
        buf = f.read(65537)
        if len(buf) > 65536:
            raise ValueError("oversize")
        return json.loads(buf)


def prompt(q):
    if (not isinstance(q, str) or not q.strip() or len(q.encode()) > 1500
            or re.search(r"[\x00-\x08\x0b-\x1f\x7f]|<\||\|>", q)):
        raise ValueError("invalid input")
    return ("<|start|>system<|message|>You are ChatGPT, a large language model trained by OpenAI.\n"
            "Knowledge cutoff: 2024-06\n\nReasoning: low\n\n# Valid channels: analysis, commentary, final. "
            "Channel must be included for every message.<|end|>"
            "<|start|>user<|message|>" + q + "<|end|>"
            "<|start|>assistant<|channel|>final<|message|>")


def answer(q, limit=96, timeout=54):
    if type(limit) is not int or not 1 <= limit <= 128:
        raise ValueError("invalid limit")
    ids = call("tokenize", {"content": prompt(q), "parse_special": True, "add_special": False})["tokens"]
    trailer = call("tokenize", {"content": "<|start|>assistant<|channel|>final<|message|>",
                                 "parse_special": True, "add_special": False})["tokens"]
    if not 1 <= len(ids) <= 1750 or len(trailer) != 5 or ids[-5:] != trailer or trailer[0] != 200006:
        raise ValueError("prompt envelope")
    result = call("completion", {"prompt": ids, "n_predict": limit, "temperature": 0,
        "cache_prompt": False, "stream": False, "seed": 42, "stop": ["<|return|>", "<|end|>"]}, timeout)
    body = result["content"].strip()
    n = result["tokens_predicted"]
    if (not body or type(n) is not int or not 1 <= n <= limit or
            any(v in body.lower() for v in ("<|", "|>", "<think", "</think", "<analysis")) or
            result.get("truncated") or result.get("stop_type") == "limit" or result.get("stopped_limit")):
        raise ValueError("incomplete final response")
    return {"text": body, "input_tokens": len(ids), "output_tokens": n}
