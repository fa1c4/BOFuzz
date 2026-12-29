#!/usr/bin/env python3
"""Create the paper-ready 3x4 RQ3 ablation figure from the current CSV."""
from __future__ import annotations

from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator, StrMethodFormatter
from data_io import read_csv

TARGETS = {
    "bloaty_fuzz_target": "bloaty", "curl_curl_fuzzer_http": "curl",
    "freetype2_ftfuzzer": "freetype2", "harfbuzz_hb-shape-fuzzer": "harfbuzz",
    "lcms_cms_transform_fuzzer": "lcms", "mbedtls_fuzz_dtlsclient": "mbedtls",
    "openthread_ot-ip6-send-fuzzer": "openthread", "proj4_proj_crs_to_crs_fuzzer": "proj4",
    "re2_fuzzer": "re2", "sqlite3_ossfuzz": "sqlite3", "vorbis_decode_fuzzer": "vorbis",
    "zlib_zlib_uncompress_fuzzer": "zlib",
}
FUZZERS = {
    "BOFuzz": ("#3B5F8A", ""), "BOFuzz-Inst": ("#9A4A47", "\\"),
    "BOFuzz-Struct": ("#6B5B8E", "/"), "BOFuzz-Random": ("#9C7A3C", "-"),
    "BOFuzz-Mean": ("#a1a1a1", "."), "BOFuzz-Fixed": ("#616161", "o"),
    "LibAFL": ("#4F7C86", "+"),
}


def main() -> None:
    df = read_csv("bofuzz_ablation_study.csv")
    missing = {"target", *FUZZERS} - set(df.columns)
    if missing:
        raise SystemExit(f"Missing columns: {sorted(missing)}")
    if set(TARGETS) - set(df.target):
        raise SystemExit(f"Missing targets: {sorted(set(TARGETS) - set(df.target))}")

    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Arial", "Liberation Sans"],
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "svg.fonttype": "none",
        "hatch.linewidth": 0.70,
    })
    fig, axes = plt.subplots(3, 4, figsize=(12.2, 8.2), squeeze=False)
    order = list(FUZZERS)
    letters = "abcdefghijkl"

    for i, (target, label) in enumerate(TARGETS.items()):
        r, c = divmod(i, 4)
        ax = axes[r, c]
        row = df[df.target == target].iloc[0]
        vals = [
            float(row[f]) if str(row[f]).strip() not in {"", "NA", "N/A", "nan"} else np.nan
            for f in order
        ]
        for x, (name, value) in enumerate(zip(order, vals)):
            if np.isfinite(value):
                color, hatch = FUZZERS[name]
                ax.bar(
                    x, value, width=0.78, color=color,
                    edgecolor="#2b2b2b", linewidth=0.65, hatch=hatch,
                )
        finite = [v for v in vals if np.isfinite(v)]
        lo, hi = min(finite), max(finite)
        pad = max((hi - lo) * 0.10, hi * 0.01, 1.0)
        ax.set_ylim(max(0, lo - pad), hi + pad)
        ax.set_title(f"({letters[i]}) {label}", fontsize=12.5, fontweight="semibold", pad=5)
        ax.set_xticks([])
        ax.yaxis.set_major_locator(MaxNLocator(nbins=5, integer=True))
        ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
        ax.tick_params(axis="y", labelsize=10, length=3.5, width=0.9)
        ax.grid(axis="y", linestyle="--", linewidth=0.55, alpha=0.4)
        ax.set_axisbelow(True)
        if c == 0:
            ax.set_ylabel("Edges covered at 24 h", fontsize=11.5, fontweight="medium")
        if r == 2:
            ax.set_xlabel("Ablation variant", fontsize=11.5, fontweight="medium")
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_linewidth(0.9)
        ax.spines["bottom"].set_linewidth(0.9)

    handles = [
        Patch(facecolor=color, edgecolor="#2b2b2b", linewidth=0.7, hatch=hatch, label=name)
        for name, (color, hatch) in FUZZERS.items()
    ]
    fig.legend(
        handles=handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.99),
        ncol=7,
        frameon=False,
        fontsize=10.8,
        handlelength=2.1,
        handleheight=1.25,
        columnspacing=0.9,
        handletextpad=0.45,
    )
    fig.subplots_adjust(left=0.08, right=0.99, bottom=0.075, top=0.90, wspace=0.32, hspace=0.42)

    out_dir = Path(__file__).resolve().parent.parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "svg"):
        path = out_dir / f"bofuzz_ablation_histogram.{ext}"
        fig.savefig(path, bbox_inches="tight", pad_inches=0.04, facecolor="white")
        print(f"[INFO] wrote {path}")
    plt.close(fig)


if __name__ == "__main__":
    main()