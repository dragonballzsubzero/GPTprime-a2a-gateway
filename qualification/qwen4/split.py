"""One real-weight Qwen4 attention component, split over two independent worker roles.

A controlled hidden-state fixture uses RMS-scaled input embeddings. It bypasses
earlier layers. This checks distributed reduction and is not an end-to-end run.
"""
import os
for key in ("OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "OMP_NUM_THREADS"):
    os.environ[key] = "2"
import base64
import hashlib
import json
import platform
import sys
import numpy as np
from weights import REV, load, manifest, digests

N = 6147
GROUPS = N // 4
K = 512
LANES = 2
JOB = os.getenv("GITHUB_RUN_ID", "local") + "-" + os.getenv("GITHUB_SHA", "local") + "-" + REV
EPS = 1e-6


def digest(data):
    return hashlib.sha256(data).hexdigest()


def norm(x, weight=0):
    return (x / np.sqrt(np.mean(x ** 2, axis=-1, keepdims=True) + EPS)) * (1.0 + weight)


def rotate(x, pos):
    # Single-axis text positions, rotary prefix of 64 channels.
    angle = pos[:, None, None] * (10_000_000.0 ** (-np.arange(32) / 32.0))[None, None, :]
    c, s = np.cos(angle), np.sin(angle)
    a, b = x[..., :32], x[..., 32:64]
    return np.concatenate((a*c - b*s, b*c + a*s, x[..., 64:]), axis=-1)


def rank(x, group_ids):
    w = load("indexer.index_qk_proj")
    q = norm((x[-1] @ w[:512].T).reshape(1, 4, 128), load("indexer.q_layernorm"))
    q = rotate(q, np.array([N - 1]))[0]
    grouped = x[:-3].reshape(GROUPS, 4, -1)[group_ids]
    # Linear projection commutes with pooling. Reference projects before pooling.
    k = norm(grouped.mean(1) @ w[512:].T, load("indexer.k_layernorm"))
    k = rotate(k[:, None], 4 * group_ids)[:, 0]
    return np.maximum(k @ q.T, 0).sum(-1) / np.sqrt(128)


def top(ids, scores):
    if not np.isfinite(scores).all():
        raise ValueError("nonfinite scores")
    order = np.lexsort((ids, -scores))[:K]
    return np.stack((ids[order], scores[order]), axis=1)


def packet(tag, lane, array, binding):
    arr = np.ascontiguousarray(array, dtype="<f8")
    if not np.isfinite(arr).all():
        raise ValueError("nonfinite send")
    data = base64.b64encode(arr.tobytes()).decode()
    head = digest(f"{JOB}/{tag}/{lane}/{binding}".encode())
    return digest((head + data).encode()) + "." + data


def unpack(value, tag, lane, shape, binding):
    if not value or len(value) > 50000:
        raise ValueError("empty or oversized packet")
    raw = base64.b64decode(value.split(".", 1)[-1], validate=True)
    arr = np.frombuffer(raw, "<f8").reshape(shape)
    if packet(tag, lane, arr, binding) != value:
        raise ValueError("altered or misplaced packet")
    return arr


def validate_rows(arr, lane):
    if lane not in range(LANES) or not isinstance(arr, np.ndarray) or arr.shape != (K, 2):
        raise ValueError("missing or malformed ranking")
    if not np.isfinite(arr).all():
        raise ValueError("nonfinite ranking")
    ids = arr[:, 0]
    if (np.any(ids < 0) or np.any(ids >= GROUPS) or np.any(ids % LANES != lane)
            or len(np.unique(ids)) != K or np.any(arr[:, 1] < 0)
            or not np.array_equal(arr, top(ids, arr[:, 1]))):
        raise ValueError("bad lane ranking")
    return arr


def select(parts):
    if len(parts) != LANES:
        raise ValueError("missing ranking partition")
    rows = np.concatenate([validate_rows(part, i) for i, part in enumerate(parts)])
    return top(rows[:, 0], rows[:, 1])[:, 0].astype(np.int64)


def indices(ids, lane):
    local = ids[ids % LANES == lane]
    positions = (local[:, None] * 4 + np.arange(4)).ravel()
    if lane == LANES - 1:
        positions = np.r_[positions, np.arange(4 * GROUPS, N)]
    return positions


def projections(x):
    q, gate = np.split((load("q_proj") @ x[-1]).reshape(16, 512), 2, -1)
    q = rotate(norm(q, load("q_norm"))[None], np.array([N - 1]))[0]
    return q, gate, load("k_proj"), load("k_norm"), load("v_proj")


def chunk(x, pos, proj):
    if not len(pos):
        # Explicit neutral packet. The coordinator checks its occupancy against
        # the selected positions, so a lost packet cannot count as an idle lane.
        return np.zeros((16, 258), dtype=np.float64)
    q, _, wk, nk, wv = proj
    k = rotate(norm((x[pos] @ wk.T).reshape(-1, 2, 256), nk), pos)
    v = (x[pos] @ wv.T).reshape(-1, 2, 256)
    z = q.reshape(2, 8, 256) @ k.transpose(1, 2, 0) / 16
    peak = z.max(-1, keepdims=True)
    weights = np.exp(z - peak)
    return np.concatenate((peak, weights.sum(-1, keepdims=True),
                           weights @ v.transpose(1, 0, 2)), -1).reshape(16, 258)


def merge(parts, counts=None):
    if len(parts) != LANES or any(not isinstance(p, np.ndarray) or p.shape != (16, 258) for p in parts):
        raise ValueError("missing or malformed stripe")
    expected = K * 4 + N % 4
    if counts is not None:
        if (len(counts) != LANES or any(type(n) is not int or n < 0 for n in counts)
                or sum(counts) != expected or counts[0] % 4 != 0 or counts[-1] % 4 != N % 4):
            raise ValueError("bad stripe counts")
    active = []
    for i, part in enumerate(parts):
        bound = expected if counts is None else counts[i]
        if not bound:
            if np.any(part != 0):
                raise ValueError("unexpected contribution from idle stripe")
            continue
        if (not np.isfinite(part).all() or (part[:, 1] < 1).any() or (part[:, 1] > bound).any()):
            raise ValueError("invalid partial")
        active.append(part)
    a = np.stack(active)
    scale = np.exp(a[..., :1] - a[..., :1].max(0))
    result = (scale * a[..., 2:]).sum(0) / (scale * a[..., 1:2]).sum(0)
    if not np.isfinite(result).all():
        raise ValueError("nonfinite result")
    return result


def reference(x, proj):
    # All groups, all selected positions, independent sort, per-head dense softmax.
    iw = load("indexer.index_qk_proj")
    query = norm((iw[:512] @ x[-1]).reshape(4, 128), load("indexer.q_layernorm"))
    query = rotate(query[None], np.asarray([N - 1]))[0]
    keys = (x[:GROUPS*4] @ iw[512:].T).reshape(GROUPS, 4, 128).mean(1)
    keys = rotate(norm(keys, load("indexer.k_layernorm"))[:, None], np.arange(GROUPS) * 4)[:, 0]
    scores = np.maximum(0, query @ keys.T).sum(0) / np.sqrt(128)
    ordered = sorted(range(GROUPS), key=lambda i: (-scores[i], i))[:K]
    pos = np.array([4*i+j for i in ordered for j in range(4)] + list(range(4*GROUPS, N)))
    q, _, wk, nk, wv = proj
    k = rotate(norm((x[pos] @ wk.T).reshape(-1, 2, 256), nk), pos)
    v = (x[pos] @ wv.T).reshape(-1, 2, 256)
    heads = []
    for h in range(16):
        logits = k[:, h//8] @ q[h] / 16
        wt = np.exp(logits - logits.max())
        heads.append((wt / wt.sum()) @ v[:, h//8])
    return ordered, scores, np.stack(heads)


def emit(tag, lane, data, binding):
    wire = packet(tag, lane, data, binding)
    print("PACKET", tag, lane, len(wire), binding, platform.machine())
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("packet=" + wire, file=out)


def main(action, lane):
    x = norm(load("embed_tokens", N).astype(np.float64))
    if action == "rank":
        ids = np.arange(lane, GROUPS, LANES)
        rows = validate_rows(top(ids, rank(x, ids)), lane)
        return emit("rank", lane, rows, manifest())
    for name in ("indexer.index_qk_proj", "indexer.q_layernorm", "indexer.k_layernorm"):
        load(name)
    parts, recovered = [], []
    for i in range(LANES):
        value = os.getenv(f"R{i}")
        if value:
            rows = unpack(value, "rank", i, (K, 2), manifest())
        else:
            ids = np.arange(i, GROUPS, LANES)
            rows = top(ids, rank(x, ids))
            recovered.append(f"R{i}")
        parts.append(rows)
    selected = select(parts)
    selection = digest(selected.astype("<i8").tobytes())
    proj = projections(x)
    binding = manifest() + "/" + selection
    if action == "attend":
        return emit("attend", lane, chunk(x, indices(selected, lane), proj), binding)
    if action != "verify":
        raise ValueError("unknown role")
    received = []
    for i in range(LANES):
        value = os.getenv(f"A{i}")
        if value:
            received.append(unpack(value, "attend", i, (16, 258), binding))
        else:
            received.append(chunk(x, indices(selected, i), proj))
            recovered.append(f"A{i}")
    # CI asserts the actual transport pattern so an all-local run cannot pass as distributed.
    if recovered != os.environ.get("EXPECTED_MISSING", "").split():
        raise ValueError(("unexpected transport", recovered))
    order, scores, gold = reference(x, proj)
    np.testing.assert_array_equal(selected, order)
    for i in range(LANES):
        ids = np.arange(i, GROUPS, LANES)
        np.testing.assert_allclose(parts[i], top(ids, scores[ids]), rtol=1e-10, atol=1e-10)
    gate = 1 / (1 + np.exp(-proj[1]))
    out = load("o_proj")
    target = out @ (gate * gold).ravel()
    errors = {}
    for missing in (None, 0, 1):
        # Recovery recomputes only the missing position stripe on the verifier.
        used = [chunk(x, indices(selected, i), proj) if i == missing else received[i] for i in range(LANES)]
        combined = merge(used, [len(indices(selected, i)) for i in range(LANES)])
        result = out @ (gate * combined).ravel()
        for got, want in ((combined, gold), (result, target)):
            np.testing.assert_allclose(got, want, rtol=1e-9, atol=1e-9, equal_nan=False)
        errors[str(missing)] = float(np.max(np.abs(result - target)))
    print("VERIFIED_QSA", json.dumps(dict(revision=REV, layer=3, positions=N, groups=GROUPS,
          selected=K, tail=N % 4, positions_per_lane=[len(indices(selected, i)) for i in range(LANES)],
          outputs=len(target), recovered=recovered, selection=selection, fixture_sha256=manifest(),
          max_abs_by_removed_lane=errors, tensors=digests), sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else None)
