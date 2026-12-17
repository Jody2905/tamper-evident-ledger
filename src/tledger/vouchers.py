"""Synthetic payment vouchers, shaped like a small government treasury's records. Made up; no real
names, accounts or amounts."""
from __future__ import annotations

import random
from datetime import date, timedelta

PAYEES = ["Kingstown Office Supplies Ltd", "Grenadine Builders Co.", "Island Fuel Services", "Windward Medical Supply",
          "Arnos Vale Catering", "Leeward IT Solutions", "Calliaqua Marine Works", "Mesopotamia Agri Inputs",
          "Bequia Freight Ltd", "Union Island Utilities", "Georgetown Hardware", "Layou Printing House"]
ACCOUNTS = {"2101": "Office supplies", "2203": "Fuel and lubricants", "2305": "Medical supplies",
            "2402": "Construction works", "2510": "IT services", "2604": "Catering", "2708": "Freight",
            "2801": "Utilities", "2903": "Printing"}
APPROVERS = ["A. Browne", "K. Charles", "M. Daniel", "S. Edwards", "T. Francis"]
MINISTRIES = ["Finance", "Health", "Education", "Agriculture", "Transport and Works"]


def vouchers(n: int, start: int = 0, seed: int = 0, first_day: date = date(2026, 1, 5)) -> list[dict]:
    rng = random.Random(seed * 1_000_003 + start)
    out = []
    for i in range(start, start + n):
        acct = rng.choice(list(ACCOUNTS))
        out.append({
            "voucher": f"PV-2026-{i + 1:06d}",
            "date": (first_day + timedelta(days=i // 40)).isoformat(),
            "ministry": rng.choice(MINISTRIES),
            "payee": rng.choice(PAYEES),
            "account": acct,
            "description": ACCOUNTS[acct],
            "amount_xcd": round(rng.lognormvariate(8, 1.1), 2),
            "approved_by": rng.choice(APPROVERS),
        })
    return out
