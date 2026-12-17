# A tamper-evident audit ledger for financial records

Who checks the people who run the database? A payments system can log every voucher, but an administrator
with access to the database can change a logged amount, delete a payment, or slip in a backdated one, and
then fix up whatever integrity checks sit in the same database. The question this project answers:
**which protections actually catch an insider, and what do they cost to check?**

It builds an append-only ledger of (synthetic) treasury payment vouchers, protects it five different ways,
attacks it as an insider at three levels of skill, and audits it.

## The five protections

| | Scheme | What the auditor keeps outside the server |
|---|---|---|
| **S0** | Database only | nothing |
| **S1** | Hash chain: each voucher's hash includes the one before it, stored with the records | nothing |
| **S2** | Hash chain, with its latest hash sent to the auditor at each checkpoint | one hash per checkpoint |
| **S3** | Merkle log (as in Certificate Transparency, [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)) with Ed25519-signed tree heads | nothing (trusts the signing key) |
| **S4** | Merkle log, plus an independent **witness** that countersigns each tree head only after the server proves it extends the last one | the last countersigned head |
| **S5** | S4 with two witnesses that compare the heads they've countersigned ("gossip") | as S4, shared |

## The insider

| Level | What they do |
|---|---|
| **naive** | edits voucher rows in the database |
| **careful** | also recomputes the hash chain and Merkle leaves, so the server's integrity data agrees with the edits |
| **with key** | also holds the ledger's signing key and re-signs every tree head (for example, the server's administrator) |

Attacks: modify an old voucher's payee and amount, delete one, insert a backdated one, swap two, cut off the
latest 50, modify a voucher added since the last checkpoint, and show two auditors two different ledgers.

## Results

### Detection

![Detection matrix](results/figures/detection_matrix.png)

1. **Integrity data kept in the same database stops only the careless.** A hash chain stored on the server
   (S1) caught every naive edit and none of the careful ones. Recomputing a hash chain needs no secret.

2. **Signatures move the problem to the key.** Signed tree heads (S3) caught every careful insider who
   couldn't sign, and **none of those who held the signing key**. They re-signed the doctored history, and
   every hash and signature checked out.

3. **What catches a key-holding insider is a copy kept somewhere they can't reach.** The witness (S4) caught
   every change to vouchers it had already countersigned, including from an insider with the key, because the
   server could not prove that the doctored ledger extends the one the witness signed. A hash chain whose
   latest hash is given to the auditor (S2) caught exactly the same attacks. **The Merkle tree is not what
   provides the protection. Keeping something outside the server is.** The Merkle tree is what makes
   checking it cheap (below).

4. **Everything since the last checkpoint is only as safe as the server.** No scheme caught a careful
   insider who changed a voucher added *after* the last checkpoint. That window is set by how often tree heads
   are signed and witnessed: the shorter the interval, the less can be changed unseen.

5. **One witness can't see a split view.** A server that showed one auditor the real ledger and another a
   doctored one passed both auditors' witnesses (S4). Only when the two witnesses compared notes (S5) did it
   show: two validly signed heads for the same 2,100 vouchers, with different roots. That pair of signatures
   is proof of the fraud that the insider can't explain away.

### What checking costs

![Proof sizes](results/figures/costs.png)

| Vouchers | Check one voucher: hash chain | Check one voucher: Merkle | Nothing old changed: hash chain | Nothing old changed: Merkle |
|---|---|---|---|---|
| 1,000 | 76 KB | 320 B | 199 KB | 288 B |
| 10,000 | 1.0 MB | 435 B | 2.0 MB | 384 B |
| 100,000 | 8.6 MB | 544 B | 20 MB | 448 B |
| 1,000,000 | **95 MB** | **640 B** | **199 MB** | **512 B** |

To check one voucher against an anchored hash chain, the auditor must fetch and re-hash every voucher after
it. A Merkle inclusion proof is 20 hashes for a million vouchers, and verifies in about 0.01 ms against
about 180 ms. Proving the ledger only grew since the last audit is likewise a few hundred bytes against the
whole ledger. That's what makes it practical for anyone (an auditor, a payee checking their own payment)
to check the ledger often, without access to the database.

The ledger itself writes about 96,000 vouchers a second into SQLite, and signing a tree head takes
0.04 ms, so frequent checkpoints are cheap.

### In practice

For a treasury or any finance office: keep the ledger append-only, sign a tree head every few minutes, and
send each one to a witness outside the finance IT team (an internal audit unit, or the Auditor General's
office) that countersigns only after checking the consistency proof. Microsoft SQL Server 2022's ledger
tables and Amazon's QLDB follow the same pattern (a hash structure plus "digests" stored elsewhere). This
project shows, attack by attack, why the "stored elsewhere" part is the one that matters.

## Try it

```
python -m venv .venv
.venv\Scripts\Activate.ps1           # macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest                               # 11 tests, including the Merkle tree against the RFC 9162 definition
tledger demo                         # a 5-step story: an altered voucher, caught by the witness
tledger all                          # detection matrix + cost benchmark -> results/  (about a minute)
```

## How it works

```
src/tledger/
  merkle.py      RFC 9162 Merkle tree: O(log n) appends, inclusion and consistency proofs and their verification
  ledger.py      SQLite ledger: records, hash chain, Merkle leaves, Ed25519-signed tree heads
  schemes.py     the five protections as auditors, the witness, and gossip between witnesses
  attacks.py     the insider's attacks at three levels
  experiment.py  the detection matrix
  bench.py       proof sizes and verification times up to 1,000,000 vouchers
  vouchers.py    synthetic payment vouchers (made up; no real data)
```

The Merkle tree stores each complete subtree as it fills up, so appending costs O(log n) hashes and any
root or proof needs O(log n) stored hashes. Leaves and inner nodes are hashed with different prefixes
(0x00 and 0x01), so a leaf can't be passed off as a node. The tests check every root against the RFC's
recursive definition, and every proof against forgeries.

## Limitations

- The witness, the gossip and the auditors run in one process here. In practice they're separate parties on
  separate machines, and the security comes from that separation.
- The insider can't touch the witness's storage, or the auditor's copy of the ledger's public key. If they
  could, no scheme here would help.
- Detection is not prevention: the ledger shows *that* history was changed, and proves it; recovering the
  original records needs a backup or the witness's copies.
- The vouchers are synthetic.

## Author

Jody-Ann Trimmingham ([@Jody2905](https://github.com/Jody2905)), whose work on financial systems and data
integrity at the Treasury Department of St Vincent and the Grenadines prompted the question.
