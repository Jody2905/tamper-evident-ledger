"""What an insider with write access to the ledger database can do, at three levels of care:

  naive      edits the voucher rows and nothing else
  careful    also recomputes the hash chain and the Merkle leaves, so the server's own integrity
             data matches the edited records; cannot sign
  with key   also has the ledger's signing key: re-signs every tree head to match (the worst case,
             e.g. an administrator of the ledger server)
"""
from __future__ import annotations

import json

from .ledger import GENESIS, Ledger, chain_next, encode, head_message
from .merkle import leaf_hash

LEVELS = ["naive", "careful", "with key"]


def _rows(db) -> list[bytes]:
    return [d for (d,) in db.execute("SELECT data FROM records ORDER BY seq")]


def _write_rows(server: Ledger, rows: list[bytes], renumber: bool = True) -> None:
    """Replace the records table, numbered 0..n-1."""
    with server.db:
        server.db.execute("DELETE FROM records")
        server.db.executemany("INSERT INTO records VALUES (?, ?)", list(enumerate(rows)))


def _edit(server: Ledger, seq: int, change: dict) -> None:
    (data,) = server.db.execute("SELECT data FROM records WHERE seq = ?", (seq,)).fetchone()
    rec = json.loads(data)
    rec.update(change)
    with server.db:
        server.db.execute("UPDATE records SET data = ? WHERE seq = ?", (encode(rec), seq))


def cover_up(server: Ledger, level: str, ts: int) -> None:
    """After editing records: recompute integrity data (careful), and re-sign heads (with key)."""
    if level == "naive":
        return
    rows = _rows(server.db)
    with server.db:
        server.db.execute("DELETE FROM chain")
        server.db.execute("DELETE FROM leaves")
        h = GENESIS
        for i, d in enumerate(rows):
            h = chain_next(h, d)
            server.db.execute("INSERT INTO chain VALUES (?, ?)", (i, h))
            server.db.execute("INSERT INTO leaves VALUES (?, ?)", (i, leaf_hash(d)))
    server.reload()
    if level == "with key":
        old = server.heads()
        with server.db:
            server.db.execute("DELETE FROM heads")
        for head in old:                                   # rewrite the whole signed history
            if head.size <= len(server.tree):
                root = server.tree.root(head.size)
                sig = server.key.sign(head_message(head.size, root, head.ts))
                with server.db:
                    server.db.execute("INSERT INTO heads VALUES (?, ?, ?, ?)", (head.size, root, head.ts, sig))
        server.sign_head(ts)


# ---- the attacks: each edits `server`, `target` is a record already covered by a checkpoint ----
def modify_amount(server: Ledger, level: str, target: int, ts: int, **_):
    _edit(server, target, {"amount_xcd": 98_750.00, "payee": "Shadow Consulting Ltd"})
    cover_up(server, level, ts)


def delete_record(server: Ledger, level: str, target: int, ts: int, **_):
    if level == "naive":
        with server.db:
            server.db.execute("DELETE FROM records WHERE seq = ?", (target,))
    else:
        rows = _rows(server.db)
        del rows[target]
        _write_rows(server, rows, renumber=True)
    cover_up(server, level, ts)


def insert_backdated(server: Ledger, level: str, target: int, ts: int, **_):
    rows = _rows(server.db)
    fake = json.loads(rows[target])
    fake.update({"voucher": fake["voucher"] + "A", "payee": "Shadow Consulting Ltd", "amount_xcd": 45_000.00})
    if level == "naive":
        with server.db:                                     # squeezed in at the end, with an old date
            server.db.execute("INSERT INTO records VALUES (?, ?)", (len(rows), encode(fake)))
    else:
        rows.insert(target + 1, encode(fake))
        _write_rows(server, rows, renumber=True)
    cover_up(server, level, ts)


def reorder(server: Ledger, level: str, target: int, ts: int, **_):
    rows = _rows(server.db)
    rows[target], rows[target + 1] = rows[target + 1], rows[target]
    _write_rows(server, rows, renumber=False)
    cover_up(server, level, ts)


def truncate(server: Ledger, level: str, ts: int, checkpoint_size: int, **_):
    rows = _rows(server.db)[: checkpoint_size - 50]       # drop the last 50 vouchers the auditor saw
    _write_rows(server, rows, renumber=False)             # (and the 100 since; it's all one cut)
    cover_up(server, level, ts)


def modify_recent(server: Ledger, level: str, ts: int, recent: int, **_):
    _edit(server, recent, {"amount_xcd": 98_750.00, "payee": "Shadow Consulting Ltd"})
    cover_up(server, level, ts)


ATTACKS = {
    "modify an old voucher": modify_amount,
    "delete an old voucher": delete_record,
    "insert a backdated voucher": insert_backdated,
    "swap two old vouchers": reorder,
    "cut off the latest 50": truncate,
    "modify a voucher since the last checkpoint": modify_recent,
}
