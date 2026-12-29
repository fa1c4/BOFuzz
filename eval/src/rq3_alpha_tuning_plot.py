#!/usr/bin/env python3
"""Plot 24h edge coverage across five alpha values in a 2x3 per-target grid.

Aligned strictly in figure geometry and typography with rq3_window_time_cov_plot.py.
Defaults read data/hyper_parameter_alpha_study.csv (with data.zip fallback) and save
results/alpha_tuning_fig.{svg,pdf}.
"""
from __future__ import annotations

import argparse
from math import isfinite
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import MaxNLocator, StrMethodFormatter
import pandas as pd
from data_io import read_csv

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT / "data" / "hyper_parameter_alpha_study.csv"
DEFAULT_SVG = ROOT / "results" / "alpha_tuning_fig.svg"
DEFAULT_PDF = ROOT / "results" / "alpha_tuning_fig.pdf"

# 与 Fig. 5 (rq3_window_time_cov_plot.py) 保持完全一致的画布尺寸和边距
FIGURE_SIZE = (11.4, 4.9)
LAYOUT_KW = dict(left=0.095, right=0.985, bottom=0.13, top=0.83, wspace=0.30, hspace=0.46)

# 2x3 固定顺序（第一行高覆盖目标，第二行中低覆盖目标），与 Fig. 5 一一对应
TARGETS = {
    "freetype2": "freetype2_ftfuzzer",
    "curl": "curl_curl_fuzzer_http",
    "harfbuzz": "harfbuzz_hb-shape-fuzzer",
    "mbedtls": "mbedtls_fuzz_dtlsclient",
    "lcms": "lcms_cms_transform_fuzzer",
    "openthread": "openthread_ot-ip6-send-fuzzer",
}
ALPHAS = ("0.2", "0.4", "0.6", "0.8", "1.0")
DEFAULT_ALPHA = "0.8"


def load_coverage(path: Path) -> dict[str, list[float]]:
    columns = [f"alpha_{alpha}_edges_covered" for alpha in ALPHAS]
    if path.is_file():
        df = pd.read_csv(path, encoding="utf-8-sig")
    else:
        df = read_csv(path.name, encoding="utf-8-sig")

    missing = {"target", *columns} - set(df.columns)
    if missing:
        raise ValueError(f"Input CSV is missing columns: {', '.join(sorted(missing))}")

    coverage: dict[str, list[float]] = {}
    valid_targets = set(TARGETS.values())
    for idx, row in df.iterrows():
        target = str(row["target"]).strip()
        if target not in valid_targets:
            continue
        if target in coverage:
            raise ValueError(f"Duplicate target in row {idx + 2}: {target}")
        try:
            values = [float(row[col]) for col in columns]
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid coverage in row {idx + 2}: {target}") from exc
        if any(not isfinite(v) or v < 0 for v in values):
            raise ValueError(f"Coverage must be finite and nonnegative: {target}")
        coverage[target] = values

    absent = valid_targets - coverage.keys()
    if absent:
        raise ValueError(f"Input CSV is missing targets: {', '.join(sorted(absent))}")
    return coverage


def make_figure(coverage: dict[str, list[float]]) -> plt.Figure:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Arial", "Liberation Sans"],
        "font.size": 11,
        "axes.labelsize": 11.5,
        "xtick.labelsize": 10,
        "ytick.labelsize": 10,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "svg.fonttype": "none",
    })

    fig, axes = plt.subplots(2, 3, figsize=FIGURE_SIZE, squeeze=False)
    x_vals = [float(a) for a in ALPHAS]
    def_idx = ALPHAS.index(DEFAULT_ALPHA)
    letters = "abcdef"

    for idx, (short_name, target_key) in enumerate(TARGETS.items()):
        r, c = divmod(idx, 3)
        ax = axes[r, c]
        vals = coverage[target_key]

        # 标出默认配置 alpha = 0.8 参考线
        ax.axvline(x_vals[def_idx], color="#d62728", linestyle="--", linewidth=1.05, alpha=0.45, zorder=1)

        # 主折线 + 节点
        ax.plot(
            x_vals, vals,
            color="#3B5F8A", linewidth=2.1, marker="o", markersize=6.4,
            markeredgecolor="white", markeredgewidth=0.75, zorder=3,
        )
        # 高亮默认 alpha = 0.8 节点
        ax.scatter(
            [x_vals[def_idx]], [vals[def_idx]],
            color="#d62728", marker="D", s=68,
            edgecolor="white", linewidth=0.85, zorder=4,
        )

        # 独立自适应 y 轴范围，清晰展现每个目标的敏感性趋势
        lo, hi = min(vals), max(vals)
        span = hi - lo
        pad = max(span * 0.24, hi * 0.004, 12.0)
        ax.set_ylim(max(0.0, lo - pad), hi + pad)
        ax.yaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
        ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))

        ax.set_xlim(0.12, 1.08)
        ax.set_xticks(x_vals)
        ax.set_xticklabels(ALPHAS)
        ax.set_title(f"({letters[idx]}) {short_name}", fontsize=12.5, fontweight="semibold", pad=5)
        ax.yaxis.grid(True, linestyle="--", linewidth=0.6, alpha=0.35)
        ax.set_axisbelow(True)
        ax.tick_params(axis="both", direction="out", length=3.5, width=0.9)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_linewidth(0.9)
        ax.spines["bottom"].set_linewidth(0.9)

    fig.supylabel("24h Coverage (edges)", fontsize=12, fontweight="semibold", x=0.014)
    fig.supxlabel(r"Static-guidance strength ($\alpha$)", fontsize=12, fontweight="semibold", y=0.025)

    handles = [
        Line2D(
            [0], [0], color="#3B5F8A", linewidth=2.1, marker="o", markersize=6.8,
            markeredgecolor="white", markeredgewidth=0.75, label="Mean 24h coverage",
        ),
        Line2D(
            [0], [0], color="#d62728", linestyle="--", linewidth=1.2, marker="D", markersize=7.2,
            markeredgecolor="white", markeredgewidth=0.75, label=r"Default ($\alpha = 0.8$)",
        ),
    ]
    fig.legend(
        handles=handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.985),
        ncol=2,
        frameon=False,
        fontsize=11.5,
        handlelength=2.4,
        columnspacing=1.8,
        handletextpad=0.5,
    )

    fig.subplots_adjust(**LAYOUT_KW)
    return fig


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--svg", type=Path, default=DEFAULT_SVG)
    parser.add_argument("--pdf", type=Path, default=DEFAULT_PDF)
    args = parser.parse_args()

    fig = make_figure(load_coverage(args.input))
    for output in (args.svg, args.pdf):
        output.parent.mkdir(parents=True, exist_ok=True)
        # 不使用 bbox_inches="tight"，保证与 Fig. 5 输出画布和子图位置像素级一致
        fig.savefig(output, dpi=300, facecolor="white")
        print(f"[INFO] Saved {output}")
    plt.close(fig)


if __name__ == "__main__":
    main()