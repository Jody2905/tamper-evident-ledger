"""tledger: a tamper-evident audit ledger for financial records, and the experiments around it.

  tledger demo        a short story: a voucher is altered by an insider with the signing key, and caught
  tledger matrix      every insider attack against every protection scheme
  tledger bench       what checking costs, from 1,000 to 1,000,000 vouchers (about a minute)
  tledger all         matrix + bench + report -> results/
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd


def demo() -> None:
    from . import attacks
    from .ledger import Ledger
    from .merkle import leaf_hash, verify_inclusion
    from .schemes import WitnessedMerkle
    from .vouchers import vouchers

    led = Ledger()
    auditor = WitnessedMerkle(led.public_key)
    led.append_many(vouchers(5000))
    head = led.sign_head(ts=1)
    auditor.checkpoint(led)
    print(f"1. Treasury ledger: {head.size:,} payment vouchers. Signed tree head {head.root.hex()[:16]}...")
    print("   The Auditor General's witness checks it and countersigns.")

    i = 1234
    seq, data = led.records()[i]
    proof = led.inclusion_proof(i, head.size)
    ok = verify_inclusion(leaf_hash(data), i, head.size, proof, head.root)
    print(f"\n2. Anyone can check one voucher without the rest: {json.loads(data)['voucher']} "
          f"(XCD {json.loads(data)['amount_xcd']:,.2f}) is in the ledger: {ok}.")
    print(f"   Proof: {len(proof)} hashes, {32 * len(proof)} bytes, for {head.size:,} vouchers.")

    led.append_many(vouchers(200, start=5000))
    print(f"\n3. Business continues: 200 more vouchers.")
    attacks.modify_amount(led, "with key", target=i, ts=2)
    print(f"\n4. An administrator with the database AND the signing key changes {json.loads(data)['voucher']} to "
          "XCD 98,750.00 for 'Shadow Consulting Ltd', recomputes every hash and re-signs every tree head.")
    print("   The ledger is internally perfect again: every hash and signature checks out.")
    found, why = auditor.audit(led)
    print(f"\n5. Next audit. Tampering detected: {found}.\n   {why}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="tledger", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["demo", "matrix", "bench", "all"])
    ap.add_argument("--out", default="results")
    ap.add_argument("--max", type=int, default=1_000_000, help="largest ledger size for the benchmark")
    a = ap.parse_args(argv)
    out = Path(a.out)
    if a.command == "demo":
        demo()
        return
    from . import bench, report
    from .experiment import matrix
    m = matrix() if a.command in ("matrix", "all") else None
    if m is not None:
        cols = ["attack", "insider", "S0", "S1", "S2", "S3", "S4", "S5"]
        print(m[cols].replace({True: "caught", False: "-"}).to_string(index=False))
    b = thr = None
    if a.command in ("bench", "all"):
        sizes = [s for s in (1_000, 10_000, 100_000, 1_000_000) if s <= a.max]
        b = bench.run(sizes)
        thr = bench.ledger_throughput()
    if a.command == "all" or (a.command == "matrix"):
        if b is None and (out / "costs.csv").exists():
            b = pd.read_csv(out / "costs.csv")
        report.write(m, b, thr, out)
        print(f"\nwrote {out / 'summary.md'}")
    elif a.command == "bench":
        out.mkdir(parents=True, exist_ok=True)
        b.to_csv(out / "costs.csv", index=False)
        print(b.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
