#!/usr/bin/env python3
"""Mean feature-weight profile across targets (mean +/- std per dimension).

For each target, average every recorded vector dimension-wise over ALL its
vectors, and compute the per-dimension standard deviation. Plot one curve per
target on a single figure:
  - x axis: the 16 schema feature dimensions
  - solid marker: per-dimension mean weight
  - line: connects the means (the "mean vector" profile)
  - shaded band: +/- 1 std (per-dimension variability)
  - each target uses a distinct color + line style + marker

Reads eval/data/bofuzz_learn_window_vectors.csv (all per-window vectors) by
default; override with --csv (e.g. learn_applied_vectors.csv for applied-only).

Output: eval/results/learn/all_targets_vector_profile.{pdf,svg}

Usage:
  python3 eval/src/learn_vector_profile_plot.py [--csv PATH] [--applied]
"""

import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CSV = ROOT / "data" / "bofuzz_learn_window_vectors.csv"
OUT_DIR = ROOT / "results" / "learn"

FEATURE_NAMES = [
    "bb_instruction_count", "numeric_immediate_count", "string_literal_ref_count",
    "const_data_ref_count", "cmp_inst_count", "arith_bitwise_count", "mem_inst_count",
    "call_count", "cfg_in_degree", "cfg_out_degree", "static_descendant_count",
    "static_ancestor_count", "entry_depth", "loop_nesting_depth", "loop_boundary_flag",
    "centrality",
]
SHORT = ["bb_inst", "num_imm", "str_ref", "const_ref", "cmp", "arith", "mem", "call",
         "in_deg", "out_deg", "desc", "anc", "depth", "loop_nest", "loop_bnd", "central"]
SHORT_NAMES = {
    "freetype2_ftfuzzer": "freetype2",
    "curl_curl_fuzzer_http": "curl",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz",
    "mbedtls_fuzz_dtlsclient": "mbedtls",
    "lcms_cms_transform_fuzzer": "lcms",
    "openthread_ot-ip6-send-fuzzer": "openthread",
}
# distinct color + linestyle + marker per target (also separable in grayscale)
STYLES = [
    ("#1f77b4", "-", "o"),
    ("#d62728", "--", "s"),
    ("#2ca02c", "-.", "^"),
    ("#9467bd", ":", "D"),
    ("#ff7f0e", "-", "v"),
    ("#8c564b", "--", "P"),
]

plt.rcParams.update({
    "pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none",
    "font.family": "sans-serif", "axes.linewidth": 0.7,
})


def load_profiles(csv_path):
    data = {}
    with open(csv_path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            data.setdefault(r["target"], []).append([float(r[k]) for k in FEATURE_NAMES])
    profiles = {}
    for t, rows in data.items():
        X = np.array(rows)
        profiles[t] = (X.mean(0), X.std(0), len(X))
    return profiles


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default=str(DEFAULT_CSV))
    parser.add_argument("--applied", action="store_true",
                        help="use learn_applied_vectors.csv (applied-only) instead")
    parser.add_argument("--errorbar", action="store_true",
                        help="draw std as error bars instead of shaded bands")
    args = parser.parse_args()
    csv_path = Path(args.csv)
    if args.applied:
        csv_path = ROOT / "data" / "learn_applied_vectors.csv"

    profiles = load_profiles(csv_path)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    x = np.arange(len(FEATURE_NAMES))

    fig, ax = plt.subplots(figsize=(11, 5.2), layout="constrained")
    for i, (t, (mean, std, n)) in enumerate(sorted(profiles.items())):
        color, ls, marker = STYLES[i % len(STYLES)]
        label = f"{SHORT_NAMES.get(t, t)} (n={n})"
        if args.errorbar:
            ax.errorbar(x, mean, yerr=std, color=color, linestyle=ls, marker=marker,
                        markersize=5, capsize=2.5, elinewidth=1.0, alpha=0.85,
                        label=label, markerfacecolor=color, markeredgecolor="black",
                        markeredgewidth=0.4)
        else:
            ax.fill_between(x, mean - std, mean + std, color=color, alpha=0.13, linewidth=0)
            ax.plot(x, mean, color=color, linestyle=ls, marker=marker, markersize=5,
                    linewidth=1.6, alpha=0.95, label=label,
                    markerfacecolor=color, markeredgecolor="black", markeredgewidth=0.4)

    ax.set_xticks(x, SHORT, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("mean feature weight", fontsize=10)
    ax.set_xlabel("schema feature dimension", fontsize=10)
    ax.set_title("BOFuzz learn-mode: mean feature-weight profile per target (band = ±1 std)",
                 fontsize=11)
    ax.tick_params(axis="y", labelsize=8)
    ax.grid(alpha=0.2, linewidth=0.4)
    ax.legend(fontsize=8, ncol=2, loc="upper right", framealpha=0.9)
    ax.set_xlim(-0.5, len(FEATURE_NAMES) - 0.5)

    stem = "all_targets_vector_profile" + ("_applied" if args.applied else "")
    for ext in ("pdf", "svg"):
        fig.savefig(OUT_DIR / f"{stem}.{ext}", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)
    print(f"saved {stem}.{{pdf,svg}}  ({len(profiles)} targets, source={csv_path.name})")
    for t, (mean, std, n) in sorted(profiles.items()):
        print(f"  {SHORT_NAMES.get(t,t):12s} n={n:3d} mean_sum={mean.sum():.3f} "
              f"avg_std={std.mean():.4f}")


if __name__ == "__main__":
    main()
