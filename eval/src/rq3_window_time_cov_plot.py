#!/usr/bin/env python3
"""Read data/window_time_cov.csv and draw grouped boxplots."""

from pathlib import Path
import math

import matplotlib
matplotlib.use("Agg")  # suitable for SSH/headless servers

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import Patch
from matplotlib.ticker import MultipleLocator


ROOT = Path(__file__).resolve().parent.parent
CSV_FILE = ROOT / "data" / "window_time_cov.csv"
PNG_FILE = ROOT / "results" / "window_time_cov_boxplot.png"
PDF_FILE = ROOT / "results" / "window_time_cov_boxplot.pdf"

WINDOWS = ["300s", "600s", "1200s", "2400s"]
PANELS = [
    ["freetype2", "curl", "harfbuzz"],
    ["mbedtls", "lcms", "openthread"],
]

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
    if not CSV_FILE.is_file():
        raise FileNotFoundError(
            f"未找到 {CSV_FILE}\n"
            "请确认 eval/data/window_time_cov.csv 存在。"
        )

    # CSV 行之间存在空行也可以正常读取。
    df = pd.read_csv(CSV_FILE, skip_blank_lines=True)
    df.columns = df.columns.str.strip()

    missing = [column for column in REQUIRED_COLUMNS if column not in df.columns]
    if missing:
        raise ValueError("CSV 缺少必要列: " + ", ".join(missing))

    df = df[REQUIRED_COLUMNS].copy()
    df["target"] = df["target"].astype(str).str.strip()
    df["window"] = df["window"].astype(str).str.strip()

    number_columns = REQUIRED_COLUMNS[2:]
    df[number_columns] = df[number_columns].apply(pd.to_numeric, errors="raise")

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
    """Convert one five-number summary to matplotlib.bxp format."""
    return {
        "whislo": float(row["lower_whisker"]),
        "q1": float(row["q1"]),
        "med": float(row["median"]),
        "q3": float(row["q3"]),
        "whishi": float(row["upper_whisker"]),
        "fliers": [],
    }


def draw_panel(ax: plt.Axes, df: pd.DataFrame, targets: list[str]) -> None:
    centers = np.arange(len(targets), dtype=float)
    offsets = {
        "300s": -0.27,
        "600s": -0.09,
        "1200s": 0.09,
        "2400s": 0.27,
    }

    for window in WINDOWS:
        stats = [as_bxp_stats(df.loc[(target, window)]) for target in targets]

        ax.bxp(
            stats,
            positions=centers + offsets[window],
            widths=0.15,
            patch_artist=True,
            showfliers=False,
            manage_ticks=False,
            boxprops={
                "facecolor": COLORS[window],
                "edgecolor": "#303030",
                "linewidth": 0.9,
                "hatch": HATCHES[window],
                "alpha": 0.82,
            },
            medianprops={"color": "#202020", "linewidth": 1.2},
            whiskerprops={"color": "#303030", "linewidth": 0.9},
            capprops={"color": "#303030", "linewidth": 0.9},
            zorder=3,
        )

    ax.set_xticks(centers)
    ax.set_xticklabels(targets, fontweight="bold")
    ax.set_xlim(-0.55, len(targets) - 0.45)

    # Each subplot uses its own y-axis range, matching the supplied figure.
    panel_df = df[df.index.get_level_values("target").isin(targets)]
    ymin = float(panel_df["lower_whisker"].min())
    ymax = float(panel_df["upper_whisker"].max())
    span = max(ymax - ymin, 1.0)
    padding = max(span * 0.055, 35.0)
    lower = math.floor((ymin - padding) / 100.0) * 100.0
    upper = math.ceil((ymax + padding) / 100.0) * 100.0
    ax.set_ylim(lower, upper)
    ax.yaxis.set_major_locator(MultipleLocator(500))

    ax.yaxis.grid(True, linewidth=0.75, alpha=0.28)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", direction="out", length=3, width=0.8)

    for spine in ax.spines.values():
        spine.set_color("#303030")
        spine.set_linewidth(0.8)


def main() -> None:
    df = load_data()

    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["DejaVu Sans", "Arial", "Liberation Sans"],
            "font.size": 11,
            "axes.labelsize": 12,
            "xtick.labelsize": 11,
            "ytick.labelsize": 10,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )

    fig, axes = plt.subplots(1, 2, figsize=(10.4, 3.35))
    draw_panel(axes[0], df, PANELS[0])
    draw_panel(axes[1], df, PANELS[1])
    axes[0].set_ylabel("24h Coverage", fontweight="bold")

    handles = [
        Patch(
            facecolor=COLORS[window],
            edgecolor="#303030",
            linewidth=0.9,
            hatch=HATCHES[window],
            alpha=0.82,
            label=window,
        )
        for window in WINDOWS
    ]
    legend = fig.legend(
        handles=handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.015),
        ncol=4,
        frameon=False,
        columnspacing=1.25,
        handlelength=1.9,
        handleheight=1.1,
        handletextpad=0.45,
    )
    for text in legend.get_texts():
        text.set_fontweight("bold")

    fig.subplots_adjust(
        left=0.075,
        right=0.988,
        bottom=0.16,
        top=0.84,
        wspace=0.22,
    )

    fig.savefig(PNG_FILE, dpi=300, bbox_inches="tight", pad_inches=0.04)
    fig.savefig(PDF_FILE, bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)

    print(f"已生成: {PNG_FILE}")
    print(f"已生成: {PDF_FILE}")


if __name__ == "__main__":
    main()
