"""Five ways to protect a ledger, each as an auditor: what it keeps outside the server at each
checkpoint, and how it audits the server later. The auditor knows the ledger's genuine public
key (given once, at setup) and trusts nothing else the server says."""
from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ledger import GENESIS, Ledger, TreeHead, chain_next
from .merkle import MerkleTree, leaf_hash, verify_consistency


class Detected(Exception):
    """Raised with the evidence an auditor found."""


def _seq_gaps(server: Ledger) -> None:
    seqs = [s for s, _ in server.records()]
    if seqs != list(range(len(seqs))):
        raise Detected("voucher sequence numbers have a gap or a duplicate")


def _recompute_chain(server: Ledger) -> list[bytes]:
    h, out = GENESIS, []
    for _, data in server.records():
        h = chain_next(h, data)
        out.append(h)
    return out


def _root_from_records(server: Ledger, size: int) -> bytes:
    recs = server.records()
    if len(recs) < size:
        raise Detected(f"signed head covers {size} records but only {len(recs)} exist")
    t = MerkleTree()
    for _, data in recs[:size]:
        t.append_hash(leaf_hash(data))
    return t.root()


class Scheme:
    name = ""
    short = ""

    def __init__(self, ledger_pub: Ed25519PublicKey):
        self.pub = ledger_pub

    def checkpoint(self, server: Ledger) -> None:
        pass

    def check(self, server: Ledger) -> None:
        """Raise Detected if tampering is found."""
        raise NotImplementedError

    def audit(self, server: Ledger) -> tuple[bool, str]:
        try:
            self.check(server)
            return False, ""
        except Detected as e:
            return True, str(e)


class DatabaseOnly(Scheme):
    name, short = "Database only", "S0"

    def check(self, server):
        _seq_gaps(server)


class HashChain(Scheme):
    name, short = "Hash chain (stored on the server)", "S1"

    def check(self, server):
        _seq_gaps(server)
        stored = [h for _, h in server.chain()]
        if stored != _recompute_chain(server):
            raise Detected("hash chain does not match the records")


class AnchoredChain(HashChain):
    name, short = "Hash chain + head sent to auditor", "S2"

    def __init__(self, ledger_pub):
        super().__init__(ledger_pub)
        self.anchor: tuple[int, bytes] | None = None

    def checkpoint(self, server):
        chain = _recompute_chain(server)
        self.anchor = (len(chain), chain[-1])

    def check(self, server):
        super().check(server)
        if self.anchor:
            n, h = self.anchor
            chain = _recompute_chain(server)
            if len(chain) < n:
                raise Detected(f"ledger is shorter ({len(chain)}) than when last audited ({n})")
            if chain[n - 1] != h:
                raise Detected(f"chain hash at record {n} differs from the copy the auditor kept")


class SignedMerkle(Scheme):
    name, short = "Merkle log + signed tree heads", "S3"

    def _latest(self, server) -> TreeHead:
        head = server.latest_head()
        if head is None:
            raise Detected("no signed tree head")
        if not head.verify(self.pub):
            raise Detected("tree head signature is not valid")
        return head

    def check(self, server):
        recs = server.records()
        if [s for s, _ in recs] != list(range(len(recs))):
            raise Detected("voucher sequence numbers have a gap or a duplicate")
        stored = server.tree.levels[0]
        if len(stored) != len(recs) or any(leaf_hash(d) != h for (_, d), h in zip(recs, stored)):
            raise Detected("records do not match the server's Merkle leaves")
        heads = server.heads()
        for h in heads:
            if not h.verify(self.pub):
                raise Detected(f"signed head at size {h.size} has an invalid signature")
        for a, b in zip(heads, heads[1:]):                   # the server's own history must be append-only
            try:
                proof = server.consistency_proof(a.size, b.size)
            except ValueError:
                raise Detected(f"server cannot prove its heads at {a.size} and {b.size} consistent")
            if not verify_consistency(a.size, b.size, a.root, b.root, proof):
                raise Detected(f"signed heads at {a.size} and {b.size} are not consistent")
        head = self._latest(server)
        if _root_from_records(server, head.size) != head.root:
            raise Detected("records do not match the signed tree head")


class WitnessedMerkle(SignedMerkle):
    name, short = "Merkle log + witness", "S4"

    def __init__(self, ledger_pub):
        super().__init__(ledger_pub)
        self.witness = Witness(ledger_pub)

    def checkpoint(self, server):
        ok, why = self.witness.cosign(server)
        if not ok:
            raise RuntimeError(f"witness refused to cosign at a checkpoint: {why}")

    def check(self, server):
        super().check(server)
        ok, why = self.witness.can_extend(server)
        if not ok:
            raise Detected(f"witness: {why}")


class Witness:
    """An independent party (e.g. the Auditor General's office) that keeps the last tree head it
    countersigned, and only countersigns a new one if the server proves it extends the old."""

    def __init__(self, ledger_pub: Ed25519PublicKey):
        self.pub = ledger_pub
        self.key = Ed25519PrivateKey.generate()
        self.last: TreeHead | None = None
        self.cosigned: list[tuple[TreeHead, bytes]] = []

    def can_extend(self, server: Ledger) -> tuple[bool, str]:
        head = server.latest_head()
        if head is None or not head.verify(self.pub):
            return False, "server's tree head is missing or not validly signed"
        if self.last is None:
            return True, ""
        if head.size < self.last.size:
            return False, f"log shrank from {self.last.size} to {head.size} records"
        try:
            proof = server.consistency_proof(self.last.size, head.size)
        except ValueError as e:
            return False, f"server cannot prove consistency ({e})"
        if not verify_consistency(self.last.size, head.size, self.last.root, head.root, proof):
            return False, (f"current log is not an extension of the one countersigned at "
                           f"{self.last.size} records: history was changed")
        return True, ""

    def cosign(self, server: Ledger) -> tuple[bool, str]:
        ok, why = self.can_extend(server)
        if ok:
            head = server.latest_head()
            self.last = head
            self.cosigned.append((head, self.key.sign(head.message())))
        return ok, why


def gossip(a: Witness, b: Witness, server: Ledger) -> tuple[bool, str]:
    """Two witnesses compare the heads they countersigned. Two validly signed heads that cannot both
    be true (same size, different roots; or one not extending the other) prove the ledger showed
    different histories to different people."""
    if not a.last or not b.last:
        return False, ""
    x, y = sorted([a.last, b.last], key=lambda h: h.size)
    if x.size == y.size:
        if x.root != y.root:
            return True, f"two signed heads for {x.size} records with different roots (equivocation)"
        return False, ""
    try:
        proof = server.consistency_proof(x.size, y.size)
    except ValueError:
        proof = []
    if not verify_consistency(x.size, y.size, x.root, y.root, proof):
        return True, "the two witnesses' heads are not consistent (equivocation)"
    return False, ""


SCHEMES = [DatabaseOnly, HashChain, AnchoredChain, SignedMerkle, WitnessedMerkle]
