'''
Plot the RQ3 component-ablation bar chart (paper Fig. 3) from CSV data.

Usage:
  python src/bofuzz_ablation_histogram.py

Input:
  ../data/bofuzz_ablation_study.csv
    One row per target; columns BOFuzz, BOFuzz-Inst, BOFuzz-Struct,
    BOFuzz-Random, BOFuzz-Mean, BOFuzz-Fixed, LibAFL hold mean 24h edge
    coverage. The variant/LibAFL values were recovered from Fig. 3 of the
    paper (raw pilot data lost); the BOFuzz column was recomputed from
    bofuzz_report_data_{alpha,beta}.csv.

Outputs:
  ../results/bofuzz_ablation_histogram.svg
  ../results/bofuzz_ablation_histogram.pdf

CSV-based replacement for bofuzz_ablation_histogram_frommd.py; the figure
layout and styling are unchanged.
'''
from __future__ import annotations

import csv
import os
from pathlib import Path
from typing import Dict, Tuple

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-cache")

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

INPUT_PATH = REPO_ROOT / "data" / "bofuzz_ablation_study.csv"

TARGETS: Dict[str, str] = {
    "bloaty_fuzz_target": "bloaty",
    "curl_curl_fuzzer_http": "curl",
    "freetype2_ftfuzzer": "freetype2",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz",
    "lcms_cms_transform_fuzzer": "lcms",
    "mbedtls_fuzz_dtlsclient": "mbedtls",
    "openthread_ot-ip6-send-fuzzer": "openthread",
    "proj4_proj_crs_to_crs_fuzzer": "proj4",
    "re2_fuzzer": "re2",
    "sqlite3_ossfuzz": "sqlite3",
    "vorbis_decode_fuzzer": "vorbis",
    "zlib_zlib_uncompress_fuzzer": "zlib",
}

# Keys are the CSV column names; order fixes the bar order in each subplot.
FUZZERS = {
    "BOFuzz": {
        "color": "#3B5F8A",   # muted navy blue
        "hatch": "",
    },
    "BOFuzz-Inst": {
        "color": "#9A4A47",   # muted brick red
        "hatch": "\\",
    },
    "BOFuzz-Struct": {
        "color": "#6B5B8E",   # muted purple
        "hatch": "/",
    },
    "BOFuzz-Random": {
        "color": "#9C7A3C",   # muted ochre
        "hatch": "-",
    },
    "BOFuzz-Mean": {
        "color": "#a1a1a1",
        "hatch": ".",
    },
    "BOFuzz-Fixed": {
        "color": "#616161",
        "hatch": "o",
    },
    "LibAFL": {
        "color": "#4F7C86",   # muted teal
        "hatch": "+",
    },
}

OUTPUT_DIR = REPO_ROOT / "results"
OUTPUT_STEM = "bofuzz_ablation_histogram"


def load_coverage(path: Path) -> Dict[Tuple[str, str], float]:
    coverage: Dict[Tuple[str, str], float] = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        required = {"target", *FUZZERS.keys()}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise SystemExit(f"Input CSV is missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            target = row["target"].strip()
            if target not in TARGETS:
                continue
            for column in FUZZERS:
                text = (row[column] or "").strip()
                if not text or text.upper() == "N/A":
                    continue
                value = float(text.replace(",", ""))
                if not np.isfinite(value) or value < 0:
                    raise SystemExit(f"Invalid coverage for {target}/{column}: {text}")
                coverage[(target, column)] = value

    absent = set(TARGETS) - {t for t, _ in coverage}
    if absent:
        raise SystemExit(f"Input CSV is missing targets: {', '.join(sorted(absent))}")
    print(f"Loaded {len(coverage)} target/configuration means from {path}")
    return coverage


def plot_histogram(coverage: Dict[Tuple[str, str], float]) -> Tuple[Path, Path]:
    fuzzer_order = list(FUZZERS.keys())
    plt.rcParams["hatch.linewidth"] = 0.8
    fig, axes = plt.subplots(2, 6, figsize=(20, 6.8))
    axes_flat = axes.ravel()

    for index, (target, title) in enumerate(TARGETS.items()):
        ax = axes_flat[index]
        values = [coverage.get((target, f), np.nan) for f in fuzzer_order]

        for xpos, fuzzer in enumerate(fuzzer_order):
            value = values[xpos]
            if not np.isfinite(value):
                continue
            style = FUZZERS[fuzzer]
            ax.bar(
                xpos,
                value,
                width=0.82,
                color=style["color"],
                edgecolor="#333333",
                linewidth=0.7,
                hatch=style["hatch"],
            )

        valid_values = [v for v in values if np.isfinite(v)]
        if valid_values:
            y_min = min(valid_values)
            y_max = max(valid_values)
            if y_min == 0 and y_max == 0:
                ax.set_ylim(0, 1)
            else:
                ax.set_ylim(y_min * 0.975, y_max * 1.025)
        else:
            ax.set_ylim(0, 1)
            ax.text(
                0.5, 0.5, "No data",
                ha="center", va="center",
                transform=ax.transAxes, fontsize=9,
            )

        # Put subfigure title below each subplot.
        ax.set_xlabel(title, fontsize=12.5, fontweight="bold", labelpad=5)

        ax.set_xlim(-0.6, len(fuzzer_order) - 0.4)
        ax.set_xticks([])
        ax.tick_params(axis="x", length=0)

        ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.45)
        ax.set_axisbelow(True)

        ax.tick_params(axis="y", labelsize=10)
        for tick_label in ax.get_yticklabels():
            tick_label.set_fontweight("bold")

        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    handles = [
        Patch(
            facecolor=style["color"],
            edgecolor="#333333",
            hatch=style["hatch"],
            label=column,
        )
        for column, style in FUZZERS.items()
    ]

    fig.legend(
        handles=handles,
        loc="upper center",
        ncol=len(FUZZERS),
        frameon=False,
        bbox_to_anchor=(0.5, 0.95),

        # Larger legend.
        prop={"size": 12.5, "weight": "bold"},
        handlelength=1.9,
        handleheight=0.85,
        handletextpad=0.45,
        columnspacing=1.15,
        labelspacing=0.25,
        borderaxespad=0.0,
    )

    fig.supylabel(
        "Mean edges covered at 24h",
        fontsize=13,
        fontweight="bold",
    )

    # Since legend is shorter, top can be larger than 0.86.
    # Since titles are now below subplots, bottom and h_pad need a bit more room.
    fig.tight_layout(
        rect=(0.02, 0.055, 1.0, 0.90),
        h_pad=1.8,
        w_pad=1.0,
    )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    svg_path = OUTPUT_DIR / f"{OUTPUT_STEM}.svg"
    pdf_path = OUTPUT_DIR / f"{OUTPUT_STEM}.pdf"
    fig.savefig(svg_path, bbox_inches="tight")
    fig.savefig(pdf_path, bbox_inches="tight")
    plt.close(fig)

    return svg_path, pdf_path


def main() -> None:
    coverage = load_coverage(INPUT_PATH)
    svg_path, pdf_path = plot_histogram(coverage)
    print(f"\nSaved:\n  - {svg_path}\n  - {pdf_path}")


if __name__ == "__main__":
    main()
