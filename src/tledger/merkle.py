"""An append-only Merkle tree, as specified for Certificate Transparency (RFC 9162, section 2.1).

leaf hash = SHA-256(0x00 || record)      node hash = SHA-256(0x01 || left || right)

The 0x00 / 0x01 prefixes stop a leaf from ever being passed off as an inner node (a "second
preimage" trick). Every complete ("perfect") subtree is stored when it fills up, so appending
costs O(log n) hashes, and any root or proof needs only O(log n) stored hashes.

Two kinds of proof, both O(log n) hashes:
  inclusion    record i is in the tree whose root is R                 (RFC 9162 2.1.3)
  consistency  the tree of size n is the tree of size m plus appended   (RFC 9162 2.1.4)
               records, with nothing earlier changed, removed or reordered
"""
from __future__ import annotations

import hashlib


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


EMPTY = hashlib.sha256(b"").digest()


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


class MerkleTree:
    def __init__(self):
        self.levels: list[list[bytes]] = [[]]       # levels[h][i]: perfect subtree of 2^h leaves

    def __len__(self) -> int:
        return len(self.levels[0])

    def append_hash(self, lh: bytes) -> int:
        self.levels[0].append(lh)
        idx, h = len(self.levels[0]) - 1, 0
        while idx % 2 == 1:                           # this append completed a bigger subtree
            if len(self.levels) == h + 1:
                self.levels.append([])
            self.levels[h + 1].append(node_hash(self.levels[h][idx - 1], self.levels[h][idx]))
            idx //= 2
            h += 1
        return len(self) - 1

    def append(self, data: bytes) -> int:
        return self.append_hash(leaf_hash(data))

    # ---- hashes of arbitrary ranges -----------------------------------------
    def _mth(self, start: int, size: int) -> bytes:
        if size == 0:
            return EMPTY
        if size & (size - 1) == 0 and start % size == 0:       # a stored perfect subtree
            return self.levels[size.bit_length() - 1][start // size]
        k = _split(size)
        return node_hash(self._mth(start, k), self._mth(start + k, size - k))

    def root(self, size: int | None = None) -> bytes:
        size = len(self) if size is None else size
        if size > len(self):
            raise ValueError("tree is smaller than requested size")
        return self._mth(0, size)

    # ---- proofs ---------------------------------------------------------------
    def inclusion_proof(self, index: int, size: int | None = None) -> list[bytes]:
        size = len(self) if size is None else size
        if not 0 <= index < size <= len(self):
            raise ValueError("index out of range")
        path, start, n, m = [], 0, size, index
        stack = []
        while n > 1:
            k = _split(n)
            if m < k:
                stack.append(self._mth(start + k, n - k))
                n = k
            else:
                stack.append(self._mth(start, k))
                start, m, n = start + k, m - k, n - k
        path = stack[::-1]
        return path

    def consistency_proof(self, old: int, new: int | None = None) -> list[bytes]:
        new = len(self) if new is None else new
        if not 0 <= old <= new <= len(self):
            raise ValueError("bad sizes")
        if old == 0 or old == new:
            return []
        out: list[bytes] = []

        def sub(m: int, start: int, n: int, whole: bool):
            if m == n:
                if not whole:
                    out.append(self._mth(start, n))
                return
            k = _split(n)
            if m <= k:
                sub(m, start, k, whole)
                out.append(self._mth(start + k, n - k))
            else:
                sub(m - k, start + k, n - k, False)
                out.append(self._mth(start, k))

        sub(old, 0, new, True)
        return out


# ---- verification (what an auditor runs; needs no access to the tree) -----------
def verify_inclusion(leaf: bytes, index: int, size: int, path: list[bytes], root: bytes) -> bool:
    """RFC 9162 2.1.3.2. `leaf` is the leaf hash."""
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(old: int, new: int, old_root: bytes, new_root: bytes, proof: list[bytes]) -> bool:
    """RFC 9162 2.1.4.2: is the size-`new` tree an append-only extension of the size-`old` tree?"""
    if old > new:
        return False
    if old == new:
        return not proof and old_root == new_root
    if old == 0:
        return not proof
    path = list(proof)
    if old & (old - 1) == 0:                 # old tree is a perfect subtree: its root is the start
        path.insert(0, old_root)
    if not path:
        return False
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0
