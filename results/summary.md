# Results

## Detection

Ledger of 2,100 vouchers: two checkpoints (at 1,000 and 2,000), then 100 more vouchers before the attack. *naive*: edits rows only. *careful*: also recomputes the hash chain and Merkle leaves. *with key*: also holds the ledger's signing key and re-signs every tree head.

![](figures/detection_matrix.png)

Schemes: **S0** Database only; **S1** Hash chain (stored on the server); **S2** Hash chain + head sent to auditor; **S3** Merkle log + signed tree heads; **S4** Merkle log + witness; **S5** Merkle log + two witnesses who compare notes.

| attack | insider | S0 | S1 | S2 | S3 | S4 | S5 |
|---|---|---|---|---|---|---|---|
| modify an old voucher | naive | missed | caught | caught | caught | caught | caught |
| modify an old voucher | careful | missed | missed | caught | caught | caught | caught |
| modify an old voucher | with key | missed | missed | caught | missed | caught | caught |
| delete an old voucher | naive | caught | caught | caught | caught | caught | caught |
| delete an old voucher | careful | missed | missed | caught | caught | caught | caught |
| delete an old voucher | with key | missed | missed | caught | missed | caught | caught |
| insert a backdated voucher | naive | missed | caught | caught | caught | caught | caught |
| insert a backdated voucher | careful | missed | missed | caught | caught | caught | caught |
| insert a backdated voucher | with key | missed | missed | caught | missed | caught | caught |
| swap two old vouchers | naive | missed | caught | caught | caught | caught | caught |
| swap two old vouchers | careful | missed | missed | caught | caught | caught | caught |
| swap two old vouchers | with key | missed | missed | caught | missed | caught | caught |
| cut off the latest 50 | naive | missed | caught | caught | caught | caught | caught |
| cut off the latest 50 | careful | missed | missed | caught | caught | caught | caught |
| cut off the latest 50 | with key | missed | missed | caught | missed | caught | caught |
| modify a voucher since the last checkpoint | naive | missed | caught | caught | caught | caught | caught |
| modify a voucher since the last checkpoint | careful | missed | missed | missed | missed | missed | missed |
| modify a voucher since the last checkpoint | with key | missed | missed | missed | missed | missed | missed |
| show two auditors different ledgers | with key | missed | missed | missed | missed | missed | caught |

### The evidence each scheme gave

- **modify an old voucher (naive)**: S5: records do not match the server's Merkle leaves
- **modify an old voucher (careful)**: S5: signed heads at 1000 and 2000 are not consistent
- **modify an old voucher (with key)**: S5: witness: current log is not an extension of the one countersigned at 2000 records: history was changed
- **delete an old voucher (naive)**: S5: voucher sequence numbers have a gap or a duplicate
- **delete an old voucher (careful)**: S5: signed heads at 1000 and 2000 are not consistent
- **delete an old voucher (with key)**: S5: witness: current log is not an extension of the one countersigned at 2000 records: history was changed
- **insert a backdated voucher (naive)**: S5: records do not match the server's Merkle leaves
- **insert a backdated voucher (careful)**: S5: signed heads at 1000 and 2000 are not consistent
- **insert a backdated voucher (with key)**: S5: witness: current log is not an extension of the one countersigned at 2000 records: history was changed
- **swap two old vouchers (naive)**: S5: records do not match the server's Merkle leaves
- **swap two old vouchers (careful)**: S5: signed heads at 1000 and 2000 are not consistent
- **swap two old vouchers (with key)**: S5: witness: current log is not an extension of the one countersigned at 2000 records: history was changed
- **cut off the latest 50 (naive)**: S5: records do not match the server's Merkle leaves
- **cut off the latest 50 (careful)**: S5: server cannot prove its heads at 1000 and 2000 consistent
- **cut off the latest 50 (with key)**: S5: witness: log shrank from 2000 to 1950 records
- **modify a voucher since the last checkpoint (naive)**: S5: records do not match the server's Merkle leaves
- **modify a voucher since the last checkpoint (careful)**: nothing found by any scheme
- **modify a voucher since the last checkpoint (with key)**: nothing found by any scheme
- **show two auditors different ledgers (with key)**: S5: two signed heads for 2100 records with different roots (equivocation)

## What checking costs

![](figures/costs.png)

| vouchers | one voucher: chain | one voucher: Merkle | nothing changed: chain | nothing changed: Merkle | verify one: chain | verify one: Merkle |
|---|---|---|---|---|---|---|
| 1,000 | 75.9 KB | 320 B | 198.6 KB | 288 B | 0.4 ms | 16.8 µs |
| 10,000 | 1.0 MB | 435 B | 2.0 MB | 384 B | 7.4 ms | 23.0 µs |
| 100,000 | 8.6 MB | 544 B | 19.9 MB | 448 B | 51.6 ms | 30.9 µs |
| 1,000,000 | 95.2 MB | 640 B | 198.6 MB | 512 B | 521.4 ms | 49.3 µs |

Ledger writes: 30,825 vouchers per second into SQLite (records, hash chain and Merkle leaves). Signing a tree head: 0.097 ms.
