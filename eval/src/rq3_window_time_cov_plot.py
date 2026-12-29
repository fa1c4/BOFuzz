#!/usr/bin/env python3
"""Read data/window_time_cov.csv and draw 2x3 per-target boxplots.

Aligned strictly in figure geometry and typography with rq3_alpha_tuning_plot.py.
"""
from __future__ import annotations

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator, StrMethodFormatter
from data_io import read_csv

ROOT = Path(__file__).resolve().parent.parent
CSV_FILE = ROOT / "data" / "window_time_cov.csv"
PNG_FILE = ROOT / "results" / "window_time_cov_boxplot.png"
PDF_FILE = ROOT / "results" / "window_time_cov_boxplot.pdf"

# 与 Fig. 4 (rq3_alpha_tuning_plot.py) 保持完全一致的画布尺寸和边距
FIGURE_SIZE = (11.4, 4.9)
LAYOUT_KW = dict(left=0.095, right=0.985, bottom=0.13, top=0.83, wspace=0.30, hspace=0.46)

WINDOWS = ["300s", "600s", "1200s", "2400s"]
DEFAULT_WINDOW = "600s"
TARGETS = ["freetype2", "curl", "harfbuzz", "mbedtls", "lcms", "openthread"]

COLORS = {
    "300s": "#6F91C2",
    "600s": "#79BC8A",
    "1200s": "#D77D7D",
    "2400s": "#9287B7",
}
HATCHES = {
    "300s": "",
    "600s": "/",
    "1200s": "\\",
    "2400s": "xx",
}

REQUIRED_COLUMNS = [
    "target",
    "window",
    "lower_whisker",
    "q1",
    "median",
    "q3",
    "upper_whisker",
]


def load_data() -> pd.DataFrame:
    if CSV_FILE.is_file():
        df = pd.read_csv(CSV_FILE, skip_blank_lines=True)
    else:
        df = read_csv(CSV_FILE.name, skip_blank_lines=True)

    df.columns = df.columns.str.strip()
    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError("CSV 缺少必要列: " + ", ".join(missing))

    df = df[REQUIRED_COLUMNS].copy()
    df["target"] = df["target"].astype(str).str.strip()
    df["window"] = df["window"].astype(str).str.strip()

    num_cols = REQUIRED_COLUMNS[2:]
    df[num_cols] = df[num_cols].apply(pd.to_numeric, errors="raise")

    valid = (
        (df["lower_whisker"] <= df["q1"])
        & (df["q1"] <= df["median"])
        & (df["median"] <= df["q3"])
        & (df["q3"] <= df["upper_whisker"])
    )
    if not valid.all():
        raise ValueError(
            "存在无效箱线图数据；必须满足：\n"
            "lower_whisker <= q1 <= median <= q3 <= upper_whisker\n\n"
            + df.loc[~valid].to_string(index=False)
        )

    if df.duplicated(["target", "window"]).any():
        raise ValueError("CSV 中存在重复的 target/window 组合。")

    return df.set_index(["target", "window"])


def as_bxp_stats(row: pd.Series) -> dict:
    return {
        "whislo": float(row["lower_whisker"]),
        "q1": float(row["q1"]),
        "med": float(row["median"]),
        "q3": float(row["q3"]),
        "whishi": float(row["upper_whisker"]),
        "fliers": [],
    }


def main() -> None:
    df = load_data()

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
        "hatch.linewidth": 0.70,
    })

    fig, axes = plt.subplots(2, 3, figsize=FIGURE_SIZE, squeeze=False)
    positions = np.arange(len(WINDOWS), dtype=float)
    def_idx = WINDOWS.index(DEFAULT_WINDOW)
    letters = "abcdef"

    for idx, target in enumerate(TARGETS):
        r, c = divmod(idx, 3)
        ax = axes[r, c]

        # 用浅绿色背景条柔和突出默认 600s 窗口
        ax.axvspan(def_idx - 0.38, def_idx + 0.38, color=COLORS[DEFAULT_WINDOW], alpha=0.11, zorder=1)

        lows, highs = [], []
        for pos, window in zip(positions, WINDOWS):
            row = df.loc[(target, window)]
            lows.append(float(row["lower_whisker"]))
            highs.append(float(row["upper_whisker"]))
            ax.bxp(
                [as_bxp_stats(row)],
                positions=[pos],
                widths=0.52,
                patch_artist=True,
                showfliers=False,
                manage_ticks=False,
                boxprops={
                    "facecolor": COLORS[window],
                    "edgecolor": "#2b2b2b",
                    "linewidth": 0.95,
                    "hatch": HATCHES[window],
                    "alpha": 0.85,
                },
                medianprops={"color": "#1a1a1a", "linewidth": 1.4},
                whiskerprops={"color": "#2b2b2b", "linewidth": 0.95},
                capprops={"color": "#2b2b2b", "linewidth": 0.95},
                zorder=3,
            )

        # 独立自适应 y 轴范围，彻底避免 curl / harfbuzz / lcms 被压扁
        ymin, ymax = min(lows), max(highs)
        span = max(ymax - ymin, 1.0)
        pad = max(span * 0.16, ymax * 0.004, 15.0)
        ax.set_ylim(max(0.0, ymin - pad), ymax + pad)
        ax.yaxis.set_major_locator(MaxNLocator(nbins=4, integer=True))
        ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))

        ax.set_xlim(-0.55, len(WINDOWS) - 0.45)
        ax.set_xticks(positions)
        ax.set_xticklabels(WINDOWS)
        ax.set_title(f"({letters[idx]}) {target}", fontsize=12.5, fontweight="semibold", pad=5)
        ax.yaxis.grid(True, linestyle="--", linewidth=0.6, alpha=0.35)
        ax.set_axisbelow(True)
        ax.tick_params(axis="both", direction="out", length=3.5, width=0.9)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_linewidth(0.9)
        ax.spines["bottom"].set_linewidth(0.9)

    fig.supylabel("24h Coverage (edges)", fontsize=12, fontweight="semibold", x=0.014)
    fig.supxlabel("TPE observation window length", fontsize=12, fontweight="semibold", y=0.025)

    handles = [
        Patch(
            facecolor=COLORS[w],
            edgecolor="#2b2b2b",
            linewidth=0.9,
            hatch=HATCHES[w],
            alpha=0.85,
            label=f"{w} (default)" if w == DEFAULT_WINDOW else w,
        )
        for w in WINDOWS
    ]
    fig.legend(
        handles=handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.985),
        ncol=4,
        frameon=False,
        fontsize=11.5,
        columnspacing=1.35,
        handlelength=2.1,
        handleheight=1.2,
        handletextpad=0.45,
    )

    fig.subplots_adjust(**LAYOUT_KW)

    PNG_FILE.parent.mkdir(parents=True, exist_ok=True)
    # 不使用 bbox_inches="tight"，保证与 Fig. 4 输出画布和子图位置像素级一致
    fig.savefig(PNG_FILE, dpi=300, facecolor="white")
    fig.savefig(PDF_FILE, facecolor="white")
    plt.close(fig)

    print(f"[INFO] 已生成: {PNG_FILE}")
    print(f"[INFO] 已生成: {PDF_FILE}")


if __name__ == "__main__":
    main()