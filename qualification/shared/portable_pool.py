"""Offline integer matrix workers for owned hardware and an operator-trusted folder."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import sys
import time

P = 2**61 - 1
LIMIT, ENTRY, BLOCK, GROUP = 2048, 32767, 8, 4
ROUNDS = 2
TAG = "portable-product-1"
MAX_BYTES = 72 * 1024**2


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def read(path, cap=MAX_BYTES):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise ValueError("oversize input")
    return json.loads(data)


def save(path, data):
    # Every result path has a single writer elected by mkdir. Publish atomically.
    if path.exists() or path.is_symlink():
        raise FileExistsError(path)
    tmp = path.with_name(".stage-" + secrets.token_hex(12))
    try:
        with tmp.open("xb") as f:
            f.write(encode(data))
            f.flush()
            os.fsync(f.fileno())
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)
        os.replace(tmp, path)
    finally:
        with suppress(FileNotFoundError):
            tmp.unlink()


def shape(matrix, n, k, bound):
    if (type(matrix) is not list or len(matrix) != n
            or any(type(row) is not list or len(row) != k or
                   any(type(x) is not int or abs(x) > bound for x in row) for row in matrix)):
        raise ValueError("invalid dimensions or numeric range")


def dims(s):
    if (type(s) is not list or len(s) != 3
            or any(type(n) is not int or not 1 <= n <= LIMIT for n in s)):
        raise ValueError("dimensions must be integers in 1..2048")
    return s


def source(path):
    doc = read(path)
    if (type(doc) is not dict or set(doc) != {"a", "b"} or
            any(type(x) is not list or not x or type(x[0]) is not list for x in doc.values())):
        raise ValueError('provide {"a":[...],"b":[...]}')
    a, b = doc["a"], doc["b"]
    s = dims([len(a), len(b), len(b[0])])
    shape(a, s[0], s[1], ENTRY)
    shape(b, s[1], s[2], ENTRY)
    return a, b, s, digest(doc)


def multiply(a, columns):
    return [[sum(x*y for x, y in zip(row, col)) for col in columns] for row in a]


def add(blocks):
    return [[sum(items) for items in zip(*rows)] for rows in zip(*blocks)]


def groups(n):
    count = (n + BLOCK-1) // BLOCK
    for base in range(0, count, GROUP):
        yield list(range(base, min(base+GROUP, count))), count + base//GROUP


def pieces(a):
    k = len(a[0])
    for ids, parity in groups(len(a)):
        data = {i: a[i*BLOCK:(i+1)*BLOCK] for i in ids}
        data[ids[-1]] = data[ids[-1]] + [[0]*k]*(BLOCK-len(data[ids[-1]]))
        yield ids, parity, {**data, parity: add(data.values())}


def create(src, folder):
    a, b, s, checksum = source(src)
    folder.mkdir(mode=0o700)
    h = {}
    for _, _, blocks in pieces(a):
        for i, rows in blocks.items():
            save(folder / f"a{i}.json", rows)
            h[str(i)] = digest(rows)
    save(folder / "b.json", b)
    meta = dict(format=TAG, run=secrets.token_hex(16), source=checksum, dims=s,
                right=digest(b), left=h)
    save(folder / "job.json", meta)
    return meta


def get_job(folder):
    j = read(folder / "job.json", 65536)
    if (type(j) is not dict or j.get("format") != TAG
            or not re.fullmatch(r"[0-9a-f]{32}", str(j.get("run", "")))):
        raise ValueError("unknown job")
    dims(j["dims"])
    return j


def result(folder, i):
    return folder / f"result{i}.json"


def claim(folder, i):
    try:
        (folder / f"claim{i}").mkdir()
    except FileExistsError:
        return False
    return True


def work(folder, limit=None):
    j = get_job(folder)
    n, k, m = j["dims"]
    b = read(folder / "b.json")
    shape(b, k, m, ENTRY)
    if digest(b) != j["right"]:
        raise ValueError("right input changed")
    columns = list(zip(*b))
    me = secrets.token_hex(8)
    done = []
    for recovery in (False, True):
        for ids, parity in groups(n):
            if recovery and all(result(folder, i).is_file() for i in ids):
                continue
            for i in ([parity] if recovery else ids):
                if limit is not None and len(done) >= limit:
                    return done
                if result(folder, i).exists() or not claim(folder, i):
                    continue
                rows = read(folder / f"a{i}.json", 1024**2)
                shape(rows, BLOCK, k, ENTRY*(len(ids) if recovery else 1))
                if digest(rows) != j["left"][str(i)]:
                    raise ValueError("left input changed")
                c = multiply(rows, columns)
                save(result(folder, i), dict(run=j["run"], i=i, worker=me, c=c))
                done.append(i)
    return done


def challenge(b):
    # Fresh random right-vector checks, private to the verifier.
    vectors = [[secrets.randbelow(P) for _ in b[0]] for _ in range(ROUNDS)]
    projected = [[v % P for v in row] for row in multiply(b, vectors)]
    bx = list(zip(*projected))

    def check(rows, scores):
        return all((u-v) % P == 0 for r, s in zip(multiply(rows, bx), multiply(scores, vectors))
                   for u, v in zip(r, s))
    return check


def finish(src, folder, *, repair=False, exact=False):
    a, b, s, checksum = source(src)
    n, k, m = s
    j = get_job(folder)
    if s != j["dims"] or checksum != j["source"]:
        raise ValueError("wrong original")
    check = challenge(b)
    out, rebuilt, repeated, rejected = [], [], [], []
    counts = Counter()
    bound = ENTRY**2*k
    columns = list(zip(*b)) if repair else None
    for ids, parity, blocks in pieces(a):
        valid = {}
        for i, rows in blocks.items():
            path = result(folder, i)
            if not path.exists():
                continue
            try:
                r = read(path, 1024**2)
                if (type(r) is not dict or r["run"] != j["run"] or type(r["i"]) is not int
                        or r["i"] != i or not re.fullmatch(r"[0-9a-f]{16}", r["worker"])):
                    raise ValueError()
                shape(r["c"], BLOCK, m, bound * (len(ids) if i == parity else 1))
                if not check(rows, r["c"]):
                    raise ValueError()
            except (KeyError, TypeError, ValueError, RecursionError):
                rejected.append(i)
                continue
            valid[i] = r["c"]
            counts[r["worker"]] += 1
        missing = [i for i in ids if i not in valid]
        required = max(0, len(missing) - int(parity in valid))
        if required and not repair:
            raise ValueError(f"insufficient coverage in group {ids}, need {required} more. "
                             "Complete work or use --repair on the owner.")
        for i in missing[:required]:
            valid[i] = multiply(blocks[i], columns)
            repeated.append(i)
        for i in missing[required:]:
            others = add([valid[t] for t in ids if t != i]) if len(ids)>1 else [[0]*m]*BLOCK
            c = [[x-y for x, y in zip(pl, rest)] for pl, rest in zip(valid[parity], others)]
            shape(c, BLOCK, m, bound)
            if not check(blocks[i], c):
                raise ValueError("failed reconstruction")
            valid[i] = c
            rebuilt.append(i)
        out.extend(row for i in ids for row in valid[i])
    out = out[:n]
    if exact and out != multiply(a, list(zip(*b))):
        raise ValueError("exact reference mismatch")
    report = dict(run=j["run"], source=checksum, dims=s, outputs=n*m, sha256=digest(out),
                  accepted_by_worker=dict(counts), reconstructed=rebuilt, recomputed=repeated,
                  rejected=rejected, exact=exact, projection_checks=ROUNDS)
    return dict(receipt=report, c=out)


def inventory():
    cpu = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
    quota = Path("/sys/fs/cgroup/cpu.max")
    if quota.exists():
        with suppress(OSError, ValueError, ZeroDivisionError):
            q, duration = quota.read_text().split()
            cpu = min(cpu, max(1, int(q)//int(duration)))
    return dict(os=platform.system(), arch=platform.machine(), logical_cpu_budget=cpu,
                suggested_workers=min(4, cpu))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="mode", required=True)
    subs.add_parser("inventory")
    for name in ("create", "work", "finish", "run"):
        sub = subs.add_parser(name)
        if name != "work":
            sub.add_argument("original", type=Path)
        sub.add_argument("folder", type=Path)
        if name == "work":
            sub.add_argument("--limit", type=int)
        if name == "run":
            sub.add_argument("--workers", type=int, default=inventory()["suggested_workers"])
        if name in ("finish", "run"):
            sub.add_argument("output", type=Path)
            sub.add_argument("--exact", action="store_true")
            sub.add_argument("--repair", action="store_true")
    args = p.parse_args()
    t = time.perf_counter()
    if args.mode == "inventory":
        return inventory()
    if args.mode == "work":
        return dict(finished=work(args.folder, args.limit))
    if args.mode == "run" and not 1 <= args.workers <= min(8, inventory()["logical_cpu_budget"]):
        raise ValueError("choose 1..8 workers within your CPU budget")
    if args.mode in ("run", "create"):
        metadata = create(args.original, args.folder)
        if args.mode == "create":
            return {k: metadata[k] for k in ("run", "dims", "source")}
        with ProcessPoolExecutor(max_workers=args.workers) as pool:
            for future in as_completed([pool.submit(work, args.folder) for _ in range(args.workers)]):
                future.result()
    data = finish(args.original, args.folder, repair=args.repair, exact=args.exact)
    data["receipt"]["command_seconds"] = round(time.perf_counter() - t, 4)
    save(args.output, data)
    return data["receipt"]


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, RecursionError) as e:
        sys.exit(f"Stopped: {e}")
