"""The ledger: an append-only store of records in SQLite, with three kinds of integrity data kept
beside the records, so each protection scheme can be tested against the same insider:

  chain    h_i = SHA-256(h_{i-1} || record_i): one hash per record, each depending on all before it
  leaves   Merkle leaf hashes (the tree is rebuilt from them when the ledger opens)
  heads    signed tree heads: (size, root, time), signed with the ledger's Ed25519 key

An insider with write access to the database file can change any of these tables. What decides
whether that is caught is what an *outside* party kept: nothing, a hash, or a witnessed signature.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .merkle import MerkleTree, leaf_hash

GENESIS = hashlib.sha256(b"tledger genesis").digest()


def encode(record: dict) -> bytes:
    """One canonical byte form per record, so the same record always hashes the same."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def chain_next(prev: bytes, data: bytes) -> bytes:
    return hashlib.sha256(prev + data).digest()


@dataclass(frozen=True)
class TreeHead:
    size: int
    root: bytes
    ts: int
    sig: bytes

    def message(self) -> bytes:
        return head_message(self.size, self.root, self.ts)

    def verify(self, pub: Ed25519PublicKey) -> bool:
        try:
            pub.verify(self.sig, self.message())
            return True
        except InvalidSignature:
            return False


def head_message(size: int, root: bytes, ts: int) -> bytes:
    return f"tledger-tree-head:v1:{size}:{root.hex()}:{ts}".encode()


class Ledger:
    def __init__(self, path: str = ":memory:", key: Ed25519PrivateKey | None = None):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS records (seq INTEGER PRIMARY KEY, data BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS chain   (seq INTEGER PRIMARY KEY, h BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS leaves  (seq INTEGER PRIMARY KEY, h BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS heads   (size INTEGER PRIMARY KEY, root BLOB, ts INTEGER, sig BLOB);
        """)
        self.key = key or Ed25519PrivateKey.generate()
        self.public_key = self.key.public_key()
        self.reload()

    # ---- state -------------------------------------------------------------------
    def reload(self) -> None:
        """Rebuild the in-memory tree from the stored leaf hashes (as after a restart)."""
        self.tree = MerkleTree()
        for (h,) in self.db.execute("SELECT h FROM leaves ORDER BY seq"):
            self.tree.append_hash(h)
        row = self.db.execute("SELECT h FROM chain ORDER BY seq DESC LIMIT 1").fetchone()
        self.chain_head = row[0] if row else GENESIS

    def __len__(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM records").fetchone()[0]

    # ---- writing -----------------------------------------------------------------
    def append(self, record: dict) -> int:
        data = encode(record)
        seq = len(self.tree)
        self.chain_head = chain_next(self.chain_head, data)
        lh = leaf_hash(data)
        self.db.execute("INSERT INTO records VALUES (?, ?)", (seq, data))
        self.db.execute("INSERT INTO chain VALUES (?, ?)", (seq, self.chain_head))
        self.db.execute("INSERT INTO leaves VALUES (?, ?)", (seq, lh))
        self.tree.append_hash(lh)
        return seq

    def append_many(self, records: list[dict]) -> None:
        with self.db:
            for r in records:
                self.append(r)

    def sign_head(self, ts: int) -> TreeHead:
        size, root = len(self.tree), self.tree.root()
        head = TreeHead(size, root, ts, self.key.sign(head_message(size, root, ts)))
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO heads VALUES (?, ?, ?, ?)", (size, root, ts, head.sig))
        return head

    # ---- what the server answers -------------------------------------------------------
    def latest_head(self) -> TreeHead | None:
        row = self.db.execute("SELECT size, root, ts, sig FROM heads ORDER BY size DESC LIMIT 1").fetchone()
        return TreeHead(*row) if row else None

    def heads(self) -> list[TreeHead]:
        return [TreeHead(*r) for r in self.db.execute("SELECT size, root, ts, sig FROM heads ORDER BY size")]

    def records(self) -> list[tuple[int, bytes]]:
        return list(self.db.execute("SELECT seq, data FROM records ORDER BY seq"))

    def chain(self) -> list[tuple[int, bytes]]:
        return list(self.db.execute("SELECT seq, h FROM chain ORDER BY seq"))

    def inclusion_proof(self, index: int, size: int) -> list[bytes]:
        return self.tree.inclusion_proof(index, size)

    def consistency_proof(self, old: int, new: int) -> list[bytes]:
        return self.tree.consistency_proof(old, new)

    def copy(self) -> "Ledger":
        """A full copy of the database and key (used to model a server that shows two versions)."""
        other = Ledger(":memory:", self.key)
        self.db.backup(other.db)
        other.reload()
        return other
