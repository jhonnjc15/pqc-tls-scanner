#!/usr/bin/env python3
"""
Analyze PQC scan results and generate paper-ready figures.

Usage:
    uv run --python 3.15 v2/analyze_pqc_scan_v2.py v2/results/scan_20260911_050034.csv
"""

import sys
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt

# ============================================================
# Paths (resolved relative to this script, not CWD)
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = SCRIPT_DIR / "graphics_v3"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# ============================================================
# CLI
# ============================================================

if len(sys.argv) < 2:
    print("Usage: uv run v2/analyze_pqc_scan_v2.py <csv_file>")
    sys.exit(1)

csv_file = Path(sys.argv[1])
if not csv_file.is_file():
    print(f"Error: CSV file not found: {csv_file}")
    sys.exit(1)

# ============================================================
# Load data
# ============================================================

df = pd.read_csv(csv_file)

# Normalize relevant columns
for column in ["protocol", "tls_version", "kex_group"]:
    if column in df.columns:
        df[column] = df[column].fillna("").astype(str).str.strip()

# Keep only HTTPS endpoints
https = df[df["protocol"].str.upper() == "HTTPS"].copy()

# ============================================================
# Matplotlib configuration (paper style)
# ============================================================

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 12,
    "axes.labelsize": 10,
    "figure.dpi": 180,
    "savefig.dpi": 300,
})

# ============================================================
# Helper function
# ============================================================

def save_gray_bar(
    series,
    title,
    ylabel,
    filename,
    rotation=0,
):
    fig, ax = plt.subplots(figsize=(6.4, 4.0))

    bars = ax.bar(
        series.index,
        series.values,
        color="0.55",
        edgecolor="0.15",
        linewidth=0.8,
    )

    ax.set_title(title)
    ax.set_ylabel(ylabel)

    ax.grid(axis="y", color="0.85", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="x", rotation=rotation)

    total = series.sum()
    ymax = max(series.values) * 1.18 if total > 0 else 1
    ax.set_ylim(0, ymax)

    if total > 0:
        for bar, value in zip(bars, series.values):
            percentage = value / total * 100
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                value + ymax * 0.015,
                f"{int(value):,} ({percentage:.1f}%)",
                ha="center",
                va="bottom",
                fontweight="bold",
            )

    fig.tight_layout()
    fig.savefig(OUTPUT_DIR / filename, bbox_inches="tight", format="pdf")
    plt.close(fig)


# ============================================================
# Figure 1
# TLS 1.2 vs TLS 1.3
# Only known TLS versions are included.
# ============================================================

tls_counts = (
    https.loc[
        https["tls_version"].isin(["TLSv1.2", "TLSv1.3"]),
        "tls_version",
    ]
    .value_counts()
    .reindex(["TLSv1.2", "TLSv1.3"])
    .fillna(0)
)

save_gray_bar(
    tls_counts,
    "TLS Version Distribution",
    "Number of HTTPS domains",
    "figure1_tls_version.pdf",
)

# ============================================================
# Figure 2
# Negotiated PQC vs Classical
# Unknown KEX is excluded.
# ============================================================

PQC_GROUPS = {
    "X25519MLKEM768",
    "MLKEM1024",
    "SecP256r1MLKEM768",
}

known_kex = https[
    https["kex_group"].isin(PQC_GROUPS)
    | (
        (https["kex_group"] != "")
        & (https["kex_group"] != "Unknown")
    )
].copy()

known_kex["kex_type"] = known_kex["kex_group"].apply(
    lambda x: "PQC (ML-KEM)" if x in PQC_GROUPS else "Classical"
)

kex_counts = (
    known_kex["kex_type"]
    .value_counts()
    .reindex(["PQC (ML-KEM)", "Classical"])
    .fillna(0)
)

save_gray_bar(
    kex_counts,
    "Negotiated Key Exchange: PQC vs. Classical",
    "Number of HTTPS domains",
    "figure2_pqc_vs_classical.pdf",
)

# ============================================================
# Figure 3
# Negotiated PQC mechanisms
# ============================================================

pqc_counts = (
    https[https["kex_group"].isin(PQC_GROUPS)]["kex_group"]
    .value_counts()
    .reindex(["X25519MLKEM768", "MLKEM1024", "SecP256r1MLKEM768"])
    .fillna(0)
)

save_gray_bar(
    pqc_counts,
    "Negotiated PQC Key Exchange Mechanisms",
    "Number of domains",
    "figure3_pqc_mechanisms.pdf",
    rotation=15,
)

# ============================================================
# Done
# ============================================================

print(f"CSV used: {csv_file}")
print(f"Figures generated in: {OUTPUT_DIR}/")
for file in sorted(OUTPUT_DIR.glob("*.pdf")):
    print(f"  {file.name}")