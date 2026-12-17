import hashlib
import random

import pytest

from tledger import attacks
from tledger.experiment import matrix, run_fork
from tledger.ledger import Ledger
from tledger.merkle import EMPTY, MerkleTree, leaf_hash, node_hash, verify_consistency, verify_inclusion
from tledger.schemes import AnchoredChain, HashChain, SignedMerkle, WitnessedMerkle
from tledger.vouchers import vouchers


def reference_root(data):
    """RFC 9162 Merkle Tree Hash, straight from the definition."""
    if not data:
        return EMPTY
    if len(data) == 1:
        return leaf_hash(data[0])
    k = 1 << ((len(data) - 1).bit_length() - 1)
    return node_hash(reference_root(data[:k]), reference_root(data[k:]))


DATA = [f"record {i}".encode() for i in range(200)]


@pytest.fixture(scope="module")
def tree():
    t = MerkleTree()
    for d in DATA:
        t.append(d)
    return t


def test_root_matches_the_rfc_definition_at_every_size(tree):
    for n in range(0, len(DATA) + 1):
        assert tree.root(n) == reference_root(DATA[:n])


def test_inclusion_proofs(tree):
    rng = random.Random(1)
    for _ in range(500):
        n = rng.randint(1, len(DATA))
        i = rng.randrange(n)
        p = tree.inclusion_proof(i, n)
        assert len(p) <= (n - 1).bit_length()
        assert verify_inclusion(leaf_hash(DATA[i]), i, n, p, tree.root(n))
        assert not verify_inclusion(leaf_hash(b"forged"), i, n, p, tree.root(n))
        if n > 1:
            assert not verify_inclusion(leaf_hash(DATA[i]), (i + 1) % n, n, p, tree.root(n))


def test_consistency_proofs(tree):
    rng = random.Random(2)
    other = hashlib.sha256(b"other").digest()
    for _ in range(500):
        n = rng.randint(1, len(DATA))
        m = rng.randint(1, n)
        p = tree.consistency_proof(m, n)
        assert verify_consistency(m, n, tree.root(m), tree.root(n), p)
        if m < n:
            assert not verify_consistency(m, n, other, tree.root(n), p)
            assert not verify_consistency(m, n, tree.root(m), other, p)


def test_rfc_known_answer():
    """Two-leaf tree from first principles."""
    t = MerkleTree()
    t.append(b"a")
    t.append(b"b")
    assert t.root() == hashlib.sha256(b"\x01" + hashlib.sha256(b"\x00a").digest()
                                      + hashlib.sha256(b"\x00b").digest()).digest()


def test_leaf_cannot_pose_as_a_node():
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    assert leaf_hash(a + b) != node_hash(a, b)          # the 0x00 / 0x01 prefixes


def test_ledger_reload_rebuilds_the_same_tree(tmp_path):
    led = Ledger(str(tmp_path / "l.db"))
    led.append_many(vouchers(300))
    root = led.tree.root()
    led2 = Ledger(str(tmp_path / "l.db"), led.key)
    assert led2.tree.root() == root and len(led2) == 300


def test_signed_heads_verify_and_forgeries_do_not():
    led = Ledger()
    led.append_many(vouchers(10))
    head = led.sign_head(ts=1)
    assert head.verify(led.public_key)
    other = Ledger()
    assert not head.verify(other.public_key)


def world():
    led = Ledger()
    schemes = [HashChain(led.public_key), AnchoredChain(led.public_key), SignedMerkle(led.public_key),
               WitnessedMerkle(led.public_key)]
    led.append_many(vouchers(400))
    led.sign_head(ts=1)
    for s in schemes:
        s.checkpoint(led)
    led.append_many(vouchers(50, start=400))
    return led, schemes


def test_clean_ledger_passes_every_audit():
    led, schemes = world()
    led.sign_head(ts=2)
    assert all(not s.audit(led)[0] for s in schemes)


def test_insider_with_key_beats_signatures_but_not_the_witness():
    led, (chain, anchored, signed, witnessed) = world()
    attacks.modify_amount(led, "with key", target=123, ts=3)
    assert not chain.audit(led)[0]
    assert not signed.audit(led)[0]                        # every hash and signature is valid again
    found, why = witnessed.audit(led)
    assert found and "history was changed" in why
    assert anchored.audit(led)[0]


def test_the_matrix_shape():
    m = matrix().set_index(["attack", "insider"])
    assert m["S4"].sum() == 16 and m["S5"].sum() == 17     # all but the unwitnessed window (and fork for S4)
    assert not m.loc[("modify a voucher since the last checkpoint", "careful"), ["S2", "S4", "S5"]].any()
    assert m.loc[("delete an old voucher", "naive"), "S0"]  # a gap in voucher numbers is visible to anyone


def test_fork_needs_gossip():
    row = run_fork()
    assert not row["S4"] and row["S5"] and "equivocation" in row["S5 evidence"]
