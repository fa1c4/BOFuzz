"""Plot coverage for five alpha values across six targets with a broken y-axis.

Show 2,000–4,000 and 10,000–12,000 edges, omitting the interval between them.

Run from any directory with ``python /path/to/src/rq3_alpha_tuning_plot.py``.
Defaults read data/hyper_parameter_alpha_study.csv and save
results/alpha_tuning_fig.svg and results/alpha_tuning_fig.pdf.

The figure uses 80% of rq3_window_time_cov_plot.py's height and matching typography.
Its width is 5% smaller than the hourly coverage figure. For the same scale in
LaTeX, use 0.475 of the text width beside the hourly figure at 0.5 of the text width.
"""

from __future__ import annotations

import argparse
import csv
from math import isfinite
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import StrMethodFormatter


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT / "data" / "hyper_parameter_alpha_study.csv"
DEFAULT_SVG = ROOT / "results/alpha_tuning_fig.svg"
DEFAULT_PDF = ROOT / "results/alpha_tuning_fig.pdf"
# Reduce the previous half-reference width by 5%; keep the height unchanged.
FIGURE_SIZE = (5.2 * 0.95, 3.35 * 0.80)

# Keep the target order from the reference coverage plot.
TARGETS = {
    "freetype2": "freetype2_ftfuzzer",
    "curl": "curl_curl_fuzzer_http",
    "harfbuzz": "harfbuzz_hb-shape-fuzzer",
    "mbedtls": "mbedtls_fuzz_dtlsclient",
    "lcms": "lcms_cms_transform_fuzzer",
    "openthread": "openthread_ot-ip6-send-fuzzer",
}
ALPHAS = ("0.2", "0.4", "0.6", "0.8", "1.0")
COLORS = ("#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd")
LINE_STYLES = ("-", "--", ":", "-.", (0, (5, 1)))
MARKERS = ("o", "s", "^", "D", "v")


def load_coverage(path: Path) -> dict[str, list[float]]:
    columns = [f"alpha_{alpha}_edges_covered" for alpha in ALPHAS]
    coverage: dict[str, list[float]] = {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        missing = {"target", *columns} - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"Input CSV is missing columns: {', '.join(sorted(missing))}")
        for row in reader:
            target = row["target"]
            if target not in TARGETS.values():
                continue
            if target in coverage:
                raise ValueError(f"Duplicate target in row {reader.line_num}: {target}")
            try:
                values = [float(row[column]) for column in columns]
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Invalid coverage in row {reader.line_num}: {target}") from exc
            if any(not isfinite(value) or value < 0 for value in values):
                raise ValueError(f"Coverage must be finite and nonnegative: {target}")
            coverage[target] = values
    absent = set(TARGETS.values()) - coverage.keys()
    if absent:
        raise ValueError(f"Input CSV is missing targets: {', '.join(sorted(absent))}")
    return coverage


def make_figure(coverage: dict[str, list[float]]) -> plt.Figure:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Arial", "Liberation Sans"],
        "font.size": 11,
        "axes.labelsize": 12,
        "xtick.labelsize": 11,
        "ytick.labelsize": 10,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })
    fig, (upper, lower) = plt.subplots(
        2, 1, sharex=True, figsize=FIGURE_SIZE, gridspec_kw={"hspace": 0.30},
    )
    positions = range(len(TARGETS))
    for index, (alpha, color, style, marker) in enumerate(
        zip(ALPHAS, COLORS, LINE_STYLES, MARKERS)
    ):
        for ax in (upper, lower):
            ax.plot(
                positions, [coverage[target][index] for target in TARGETS.values()],
                label=rf"$\alpha = {alpha}$", color=color, linestyle=style,
                linewidth=1.6, marker=marker, markersize=3.5,
            )

    upper.set_ylim(10000, 12000)
    upper.set_yticks(range(10000, 12001, 500))
    lower.set_ylim(2000, 4000)
    lower.set_yticks(range(2000, 4001, 500))
    lower.set_xticks(list(positions), labels=list(TARGETS))
    lower.set_xlim(-0.5, len(TARGETS) - 0.5)
    for label in lower.get_xticklabels():
        label.set_fontweight("bold")
    lower.tick_params(axis="x", labelsize=8)
    lower.set_xlabel("Targets", fontweight="bold")
    fig.supylabel("Coverage (edges)", fontsize=12, fontweight="bold", x=0.02)
    for ax in (upper, lower):
        ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
        ax.grid(color="#d8dee5", linewidth=0.7)
        ax.spines[["top", "right"]].set_visible(False)
    upper.spines["bottom"].set_visible(False)
    upper.tick_params(axis="x", bottom=False, labelbottom=False)
    upper.legend(
        loc="upper right", ncol=3, frameon=False,
        fontsize=8, handlelength=1.9, columnspacing=1.0, handletextpad=0.45,
    )

    # Matching slashes indicate the omitted 4,000–10,000 interval.
    break_style = dict(
        marker=[(-1, -0.5), (1, 0.5)], markersize=8, linestyle="none",
        color="black", markeredgewidth=1.2, clip_on=False,
    )
    upper.plot([0], [0], transform=upper.transAxes, **break_style)
    lower.plot([0], [1], transform=lower.transAxes, **break_style)
    fig.subplots_adjust(left=0.18, right=0.98, bottom=0.19, top=0.95)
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
        fig.savefig(output, dpi=220)
        print(f"Saved {output}")
    plt.close(fig)


if __name__ == "__main__":
    main()
