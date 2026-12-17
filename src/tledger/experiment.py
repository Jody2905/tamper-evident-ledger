"""The detection experiment: build a ledger, let every scheme take its checkpoints, attack, audit.

Timeline (same for every cell of the matrix):
  1. 1,000 vouchers, signed head, checkpoint 1
  2. 1,000 more, signed head, checkpoint 2
  3. 100 more vouchers, not yet checkpointed (the normal state between audits)
  4. the insider attacks
  5. every scheme audits

S5 is two witnessed auditors who also compare notes ("gossip"). It matters for the fork attack:
the server shows auditor A the true ledger and auditor B a doctored one.
"""
from __future__ import annotations

import pandas as pd

from . import attacks as A
from .ledger import Ledger
from .schemes import SCHEMES, WitnessedMerkle, gossip
from .vouchers import vouchers

BATCH, RECENT = 1000, 100


def world(seed: int = 0):
    server = Ledger()
    schemes = [S(server.public_key) for S in SCHEMES]
    witnessed_b = WitnessedMerkle(server.public_key)          # the second auditor of S5
    t = 1
    for b in range(2):
        server.append_many(vouchers(BATCH, start=b * BATCH, seed=seed))
        server.sign_head(ts=t)
        t += 1
        for s in schemes + [witnessed_b]:
            s.checkpoint(server)
    server.append_many(vouchers(RECENT, start=2 * BATCH, seed=seed))
    return server, schemes, witnessed_b


def run_cell(attack: str, level: str, seed: int = 0) -> dict:
    server, schemes, wb = world(seed)
    target = 500 + seed                                         # a voucher both checkpoints covered
    A.ATTACKS[attack](server, level, target=target, ts=100, checkpoint_size=2 * BATCH,
                      recent=2 * BATCH + RECENT // 2)
    row = {"attack": attack, "insider": level}
    for s in schemes:
        found, why = s.audit(server)
        row[s.short] = found
        row[f"{s.short} evidence"] = why
    # S5: two witnessed auditors, same server, compare notes
    a, b = schemes[4], wb
    found = a.audit(server)[0] or b.audit(server)[0]
    g_found, g_why = gossip(a.witness, b.witness, server)
    row["S5"] = found or g_found
    row["S5 evidence"] = row["S4 evidence"] or g_why
    return row


def run_fork(seed: int = 0) -> dict:
    """The server keeps two versions after checkpoint 2: auditor A sees the real one, auditor B a
    version where a recent voucher is changed. Both are then checkpointed again (checkpoint 3)."""
    real, schemes_a, wa = world(seed)
    fake = real.copy()
    A.modify_recent(fake, "with key", ts=50, recent=2 * BATCH + RECENT // 2)
    real.sign_head(ts=50)
    schemes_b = [S(real.public_key) for S in SCHEMES]
    # B's auditors shared checkpoints 1-2 with A's (they saw the same true ledger then)
    for sa, sb in zip(schemes_a, schemes_b):
        sb.__dict__.update({k: v for k, v in sa.__dict__.items() if k != "witness"})
    schemes_b[4].witness.last = schemes_a[4].witness.last
    for s in schemes_a:
        s.checkpoint(real)
    for s in schemes_b:
        s.checkpoint(fake)
    row = {"attack": "show two auditors different ledgers", "insider": "with key"}
    for sa, sb in zip(schemes_a, schemes_b):
        fa, wa_ = sa.audit(real)
        fb, wb_ = sb.audit(fake)
        row[sa.short] = fa or fb
        row[f"{sa.short} evidence"] = wa_ or wb_
    g_found, g_why = gossip(schemes_a[4].witness, schemes_b[4].witness, real)
    row["S5"] = row["S4"] or g_found
    row["S5 evidence"] = row["S4 evidence"] or g_why
    return row


def matrix(seed: int = 0) -> pd.DataFrame:
    rows = [run_cell(a, lv, seed) for a in A.ATTACKS for lv in A.LEVELS]
    rows.append(run_fork(seed))
    return pd.DataFrame(rows)
