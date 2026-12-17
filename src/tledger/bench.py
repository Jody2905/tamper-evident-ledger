"""What protection costs: building it, and what an auditor must download and hash to check it.

Two audit questions, at ledger sizes from 1,000 to 1,000,000 vouchers:
  one voucher     "is voucher i in the ledger I checkpointed?"
                  chain: re-hash every voucher from i to the anchored head
                  Merkle: one inclusion proof (log2 n hashes)
  append-only     "is today's ledger yesterday's plus new vouchers, nothing changed?"
                  chain: re-hash every voucher added since (and trust nothing older changed only
                  because the anchor still matches, which means re-hashing from the start)
                  Merkle: one consistency proof (about log2 n hashes)
"""
from __future__ import annotations

import random
import statistics
import time

import pandas as pd

from .ledger import GENESIS, Ledger, chain_next, encode
from .merkle import MerkleTree, leaf_hash, verify_consistency, verify_inclusion
from .vouchers import vouchers


def _timeit(fn, reps: int = 5) -> float:
    out = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return statistics.median(out)


def run(sizes=(1_000, 10_000, 100_000, 1_000_000), seed: int = 0, log=print) -> pd.DataFrame:
    rows = []
    rng = random.Random(seed)
    biggest = max(sizes)
    log(f"generating {biggest:,} vouchers ...")
    data = [encode(v) for v in vouchers(biggest, seed=seed)]
    rec_bytes = sum(len(d) for d in data) / len(data)
    for n in sizes:
        d = data[:n]
        t0 = time.perf_counter()
        h, chain = GENESIS, []
        for x in d:
            h = chain_next(h, x)
            chain.append(h)
        chain_build = time.perf_counter() - t0
        t0 = time.perf_counter()
        tree = MerkleTree()
        for x in d:
            tree.append(x)
        root = tree.root()
        merkle_build = time.perf_counter() - t0

        # one voucher: average over random positions
        idx = [rng.randrange(n) for _ in range(20)]

        def chain_one(i):
            hh = chain[i - 1] if i else GENESIS          # server-supplied starting point (untrusted;
            for x in d[i:]:                              # the anchored head at the end is what counts)
                hh = chain_next(hh, x)
            assert hh == chain[-1]

        chain_one_s = statistics.mean(_timeit(lambda i=i: chain_one(i), reps=1) for i in idx[:5])
        chain_one_bytes = statistics.mean((n - i) * rec_bytes for i in idx)
        proofs = [(i, tree.inclusion_proof(i)) for i in idx]
        leaves = {i: leaf_hash(d[i]) for i in idx}
        merkle_one_s = _timeit(lambda: [verify_inclusion(leaves[i], i, n, p, root) for i, p in proofs], 3) / len(idx)
        merkle_one_bytes = statistics.mean(32 * len(p) for _, p in proofs)

        # append-only since an audit at half the size
        old = n // 2
        old_root = tree.root(old)
        cproof = tree.consistency_proof(old, n)
        merkle_app_s = _timeit(lambda: verify_consistency(old, n, old_root, root, cproof), 20)

        def chain_app():
            hh = GENESIS
            for x in d:
                hh = chain_next(hh, x)
            assert hh == chain[-1]

        chain_app_s = _timeit(chain_app, reps=1 if n >= 100_000 else 3)
        rows.append({
            "records": n, "chain_build_s": chain_build, "merkle_build_s": merkle_build,
            "chain_one_bytes": chain_one_bytes, "merkle_one_bytes": merkle_one_bytes,
            "chain_one_ms": chain_one_s * 1000, "merkle_one_ms": merkle_one_s * 1000,
            "chain_append_only_bytes": n * rec_bytes, "merkle_append_only_bytes": 32 * len(cproof),
            "chain_append_only_ms": chain_app_s * 1000, "merkle_append_only_ms": merkle_app_s * 1000,
        })
        log(f"  {n:>9,} vouchers: Merkle proof {32 * len(proofs[0][1])} B vs chain "
            f"{chain_one_bytes / 1e6:.2f} MB to check one voucher")
    return pd.DataFrame(rows)


def ledger_throughput(n: int = 20_000, seed: int = 0) -> dict:
    """Vouchers per second into the SQLite ledger (records + chain + Merkle leaves), and signing."""
    led = Ledger()
    vs = vouchers(n, seed=seed)
    t0 = time.perf_counter()
    led.append_many(vs)
    append_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    for k in range(100):
        led.sign_head(ts=k)
    sign_ms = (time.perf_counter() - t0) / 100 * 1000
    return {"vouchers_per_s": n / append_s, "sign_head_ms": sign_ms}
