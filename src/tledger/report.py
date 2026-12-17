"""Figures and results/summary.md."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

from .schemes import SCHEMES  # noqa: E402

SCHEME_NAMES = {S.short: S.name for S in SCHEMES} | {"S5": "Merkle log + two witnesses who compare notes"}
COLS = ["S0", "S1", "S2", "S3", "S4", "S5"]
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
CAUGHT, MISSED = "#cfe8d5", "#f6d3d3"           # status fills, always paired with a text label
BLUE, ORANGE = "#257de0", "#f47230"
plt.rcParams.update({"font.size": 10, "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left",
                     "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 150})


def fig_matrix(m: pd.DataFrame, path: Path) -> None:
    n = len(m)
    fig, ax = plt.subplots(figsize=(11.5, 0.38 * n + 2.2))
    for r, row in enumerate(m.itertuples(index=False)):
        for c, col in enumerate(COLS):
            ok = bool(getattr(row, col))
            ax.add_patch(plt.Rectangle((c, r), 0.96, 0.9, color=CAUGHT if ok else MISSED, lw=0))
            ax.text(c + 0.48, r + 0.47, "caught" if ok else "missed", ha="center", va="center",
                    fontsize=8.5, color=INK, fontweight="bold" if ok else "normal")
    labels = [f"{a}  ({i})" for a, i in zip(m["attack"], m["insider"])]
    ax.set_xlim(0, len(COLS))
    ax.set_ylim(n, 0)
    ax.set_yticks([r + 0.45 for r in range(n)], labels)
    import textwrap
    ax.set_xticks([c + 0.48 for c in range(len(COLS))],
                  [f"{c}\n" + textwrap.fill(SCHEME_NAMES[c], 16) for c in COLS], fontsize=8.5)
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_title("Which protection catches which insider attack", pad=78)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def fig_costs(b: pd.DataFrame, path: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, (q, title) in zip(axes, [("one", "Check one voucher"), ("append_only", "Check nothing old changed")]):
        ax.plot(b["records"], b[f"chain_{q}_bytes"], color=BLUE, lw=2, marker="o", ms=5, label="hash chain")
        ax.plot(b["records"], b[f"merkle_{q}_bytes"], color=ORANGE, lw=2, marker="o", ms=5, label="Merkle proof")
        last = b.iloc[-1]
        ax.annotate(f"{last[f'chain_{q}_bytes'] / 1e6:,.0f} MB", (last["records"], last[f"chain_{q}_bytes"]),
                    xytext=(-8, 8), textcoords="offset points", ha="right", fontsize=9, color=INK)
        ax.annotate(f"{last[f'merkle_{q}_bytes']:,.0f} bytes", (last["records"], last[f"merkle_{q}_bytes"]),
                    xytext=(-8, 8), textcoords="offset points", ha="right", fontsize=9, color=INK)
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_title(title)
        ax.set_xlabel("vouchers in the ledger")
        ax.grid(color=GRID, lw=0.6)
        ax.set_axisbelow(True)
    axes[0].set_ylabel("data the auditor must fetch and hash (bytes)")
    axes[0].legend(frameon=False, loc="center right")
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def _md(t: pd.DataFrame) -> str:
    cols = list(t.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for row in t.itertuples(index=False):
        out.append("| " + " | ".join(str(v) for v in row) + " |")
    return "\n".join(out)


def _size(b: float) -> str:
    return f"{b / 1e6:,.1f} MB" if b >= 1e6 else (f"{b / 1e3:,.1f} KB" if b >= 1e3 else f"{b:,.0f} B")


def write(m: pd.DataFrame, b: pd.DataFrame | None, thr: dict | None, out: Path) -> Path:
    figs = out / "figures"
    figs.mkdir(parents=True, exist_ok=True)
    m.to_csv(out / "detection_matrix.csv", index=False)
    fig_matrix(m, figs / "detection_matrix.png")
    t = m[["attack", "insider"] + COLS].copy()
    for c in COLS:
        t[c] = t[c].map({True: "caught", False: "missed"})
    lines = ["# Results", "", "## Detection", "",
             "Ledger of 2,100 vouchers: two checkpoints (at 1,000 and 2,000), then 100 more vouchers before the "
             "attack. *naive*: edits rows only. *careful*: also recomputes the hash chain and Merkle leaves. "
             "*with key*: also holds the ledger's signing key and re-signs every tree head.", "",
             "![](figures/detection_matrix.png)", "",
             "Schemes: " + "; ".join(f"**{k}** {v}" for k, v in SCHEME_NAMES.items()) + ".", "",
             _md(t), "", "### The evidence each scheme gave", ""]
    for row in m.to_dict("records"):
        ev = {c: row.get(f"{c} evidence") or "" for c in COLS}
        best = next((f"{c}: {ev[c]}" for c in ("S5", "S4", "S2", "S3", "S1", "S0") if ev.get(c)),
                    "nothing found by any scheme")
        lines.append(f"- **{row['attack']} ({row['insider']})**: {best}")
    lines.append("")
    if b is not None:
        b.to_csv(out / "costs.csv", index=False)
        fig_costs(b, figs / "costs.png")
        c = pd.DataFrame({
            "vouchers": b["records"].map(lambda x: f"{x:,}"),
            "one voucher: chain": b["chain_one_bytes"].map(_size),
            "one voucher: Merkle": b["merkle_one_bytes"].map(_size),
            "nothing changed: chain": b["chain_append_only_bytes"].map(_size),
            "nothing changed: Merkle": b["merkle_append_only_bytes"].map(_size),
            "verify one: chain": b["chain_one_ms"].map(lambda x: f"{x:,.1f} ms"),
            "verify one: Merkle": b["merkle_one_ms"].map(lambda x: f"{x * 1000:,.1f} µs"),
        })
        lines += ["## What checking costs", "", "![](figures/costs.png)", "", _md(c), ""]
    if thr:
        lines += [f"Ledger writes: {thr['vouchers_per_s']:,.0f} vouchers per second into SQLite (records, hash chain "
                  f"and Merkle leaves). Signing a tree head: {thr['sign_head_ms']:.3f} ms.", ""]
    (out / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    return out
