#!/usr/bin/env python3
"""Density-equalized (monotone nonlinear warp) 2D PCA scatter of BOFuzz
learn-mode TPE feature weight vectors.

Reads eval/data/bofuzz_learn_window_vectors.csv (one row per window:
pre-trigger observation vectors merged with post-trigger applied vectors,
the same-window observation filtered out).

Each axis is monotonically warped by the empirical point distribution
(85% density-equalizing + 15% linear): crowded regions are expanded, empty
gaps compressed. Tick labels show the original PC values at their warped
positions. A small linear-scale context inset is placed automatically in
the quietest corner. Points are colored by 3-hour run-time bins
(0-3, ..., 21-24h, viridis); identical vectors (LockedBest / fallback
repeats) are drawn once with size ~ sqrt(multiplicity).

Outputs eval/results/learn/<target>_learn_vector_zoom.{pdf,svg} and
all_targets_learn_vector_zoom.{pdf,svg}.

Usage:
  python3 eval/src/learn_vector_pca_plot.py            # all 6 targets + combined
  python3 eval/src/learn_vector_pca_plot.py --target curl_curl_fuzzer_http
"""

import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # suitable for SSH/headless servers
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import BoundaryNorm, ListedColormap

ROOT = Path(__file__).resolve().parent.parent
VECTORS_CSV = ROOT / "data" / "bofuzz_learn_window_vectors.csv"
OUT_DIR = ROOT / "results" / "learn"

WINDOW_SECS = 600
BIN_LABELS = [f"{4*i}–{4*i+4}h" for i in range(6)]
FEATURE_NAMES = [
    "bb_instruction_count", "numeric_immediate_count", "string_literal_ref_count",
    "const_data_ref_count", "cmp_inst_count", "arith_bitwise_count", "mem_inst_count",
    "call_count", "cfg_in_degree", "cfg_out_degree", "static_descendant_count",
    "static_ancestor_count", "entry_depth", "loop_nesting_depth", "loop_boundary_flag",
    "centrality",
]
SHORT_NAMES = {
    "freetype2_ftfuzzer": "freetype2",
    "curl_curl_fuzzer_http": "curl",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz",
    "mbedtls_fuzz_dtlsclient": "mbedtls",
    "lcms_cms_transform_fuzzer": "lcms",
    "openthread_ot-ip6-send-fuzzer": "openthread",
}

plt.rcParams.update({
    "pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none",
    "font.family": "sans-serif", "axes.linewidth": 0.6,
    "xtick.direction": "in", "ytick.direction": "in",
    "xtick.major.width": 0.5, "ytick.major.width": 0.5,
})


def load_data():
    targets = {}
    with open(VECTORS_CSV, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            targets.setdefault(r["target"], []).append({
                "window": int(r["window_id"]),
                "vec": [float(r[k]) for k in FEATURE_NAMES],
            })
    for pts in targets.values():
        pts.sort(key=lambda p: p["window"])
    return targets


def pca(X):
    Xc = X - X.mean(0)
    _, s, Vt = np.linalg.svd(Xc, full_matrices=False)
    ev = s**2 / (s**2).sum()
    return Xc @ Vt[:2].T, ev[:2]


def bin_of(window):
    return min(5, int(window * WINDOW_SECS / 3600 // 4))


def time_cmap_norm():
    # 8 equidistant spectrum colors: 赤橙黄绿青蓝紫
    # HSV hue swept linearly 0deg (red) -> 280deg (purple), S/V fixed,
    # then converted to RGB (linear RGB interpolation would go muddy).
    from matplotlib.colors import hsv_to_rgb
    hues = np.linspace(0.0, 280.0, 6) / 360.0
    rgb = hsv_to_rgb(np.stack([hues, np.full(6, 0.9), np.full(6, 0.95)], axis=1))
    cmap = ListedColormap(rgb)
    norm = BoundaryNorm(np.arange(7) - 0.5, 6)
    return cmap, norm


def density_warp(v, lam=0.15):
    """Monotone axis warp: expand crowded regions, compress empty gaps.

    Display position blends the empirical CDF (density-equalizing, weight
    1-lam) with the linear scale (weight lam) so gaps shrink but remain
    visible. Returns (forward warp, inverse warp).
    """
    uniq, counts = np.unique(v, return_counts=True)
    n = len(v)
    cum = np.cumsum(counts)
    mid = (cum - counts / 2.0) / n
    if uniq[-1] > uniq[0]:
        lin = (uniq - uniq[0]) / (uniq[-1] - uniq[0])
    else:
        lin = np.zeros_like(uniq)
    disp = (1 - lam) * mid + lam * lin

    def f(x):
        return np.interp(x, uniq, disp)

    def finv(d):
        return np.interp(d, disp, uniq)

    return f, finv


def quiet_corner(X, Y, size=0.34):
    """Inset rectangle in the corner containing the fewest points."""
    corners = {
        (0.03, 0.03): ((X < 0.4) & (Y < 0.4)).sum(),
        (0.97 - size, 0.03): ((X > 0.6) & (Y < 0.4)).sum(),
        (0.03, 0.97 - size): ((X < 0.4) & (Y > 0.6)).sum(),
        (0.97 - size, 0.97 - size): ((X > 0.6) & (Y > 0.6)).sum(),
    }
    x0, y0 = min(corners, key=corners.get)
    return [x0, y0, size, size]


def point_sizes(points, base=24):
    vecs = np.array([p["vec"] for p in points])
    _, inv, counts = np.unique(vecs, axis=0, return_inverse=True, return_counts=True)
    return np.clip(base + 0.55 * base * np.sqrt(counts - 1), base, 6.5 * base), inv


def warped_coords(coords):
    fx, fxinv = density_warp(coords[:, 0])
    fy, fyinv = density_warp(coords[:, 1])
    return fx(coords[:, 0]), fy(coords[:, 1]), fxinv, fyinv


def save_fig(fig, stem):
    for ext in ("pdf", "svg"):
        fig.savefig(OUT_DIR / f"{stem}.{ext}", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)
    print(f"saved {stem}.{{pdf,svg}}")


def zoom_figure(name, points, coords, ev):
    fig, ax = plt.subplots(figsize=(5.6, 4.6), layout="constrained")
    cmap, norm = time_cmap_norm()
    bins = np.array([bin_of(p["window"]) for p in points])
    sizes, inv = point_sizes(points)
    X, Y, fxinv, fyinv = warped_coords(coords)
    ax.scatter(X, Y, c=bins, cmap=cmap, norm=norm, marker="o", s=sizes[inv],
               alpha=0.8, edgecolors="black", linewidths=0.25)
    td = np.linspace(0.06, 0.94, 5)
    xl = [f"{fxinv(t):.2f}" for t in td]
    yl = [f"{fyinv(t):.2f}" for t in td]
    kx = [i for i in range(len(td)) if i == 0 or xl[i] != xl[i - 1]]
    ky = [i for i in range(len(td)) if i == 0 or yl[i] != yl[i - 1]]
    ax.set_xticks(td[kx], [xl[i] for i in kx])
    ax.set_yticks(td[ky], [yl[i] for i in ky])
    ax.set_xlim(-0.03, 1.03)
    ax.set_ylim(-0.03, 1.03)
    ax.set_xlabel(f"PC1 ({ev[0]:.1%}, density-equalized)", fontsize=8, labelpad=2)
    ax.set_ylabel(f"PC2 ({ev[1]:.1%}, density-equalized)", fontsize=8, labelpad=2)
    ax.tick_params(labelsize=6.5, length=2.5)
    ax.grid(alpha=0.15, linewidth=0.4)
    ax.set_title(f"{SHORT_NAMES.get(name, name)} — crowded regions expanded, gaps compressed",
                 fontsize=8.5, pad=4)
    sm = plt.cm.ScalarMappable(cmap=cmap, norm=norm)
    cb = fig.colorbar(sm, ax=ax, ticks=np.arange(6), shrink=0.9, pad=0.02, aspect=16)
    cb.ax.set_yticklabels(BIN_LABELS, fontsize=6)
    cb.set_label("run time bin", fontsize=7, labelpad=2)
    cb.ax.tick_params(length=2, labelsize=6)
    axin = ax.inset_axes(quiet_corner(X, Y))
    axin.scatter(coords[:, 0], coords[:, 1], c=bins, cmap=cmap, norm=norm,
                 marker="o", s=4, alpha=0.8, linewidths=0)
    axin.set_xticks([])
    axin.set_yticks([])
    axin.set_title("linear context", fontsize=6, pad=2)
    for s in axin.spines.values():
        s.set_linewidth(0.5)
    return fig


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default=None, help="draw only this target (no combined figure)")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    targets = load_data()
    names = [args.target] if args.target else list(targets)

    panels = []
    for name in names:
        points = targets[name]
        X = np.array([p["vec"] for p in points])
        coords, ev = pca(X)
        panels.append((name, points, coords, ev))
        print(f"{name}: n={len(points)} PC1={ev[0]:.1%} PC2={ev[1]:.1%}")
        save_fig(zoom_figure(name, points, coords, ev), f"{name}_learn_vector_zoom")

    if args.target:
        return

    fig = plt.figure(figsize=(7.5, 5.2), layout="constrained")
    gs = fig.add_gridspec(2, 3, wspace=0.24, hspace=0.34)
    cmap, norm = time_cmap_norm()
    for i, (name, points, coords, ev) in enumerate(panels):
        ax = fig.add_subplot(gs[i // 3, i % 3])
        bins = np.array([bin_of(p["window"]) for p in points])
        X, Y, _, _ = warped_coords(coords)
        ax.scatter(X, Y, c=bins, cmap=cmap, norm=norm,
                   marker="o", s=11, alpha=0.8, edgecolors="black", linewidths=0.2)
        ax.set_xlim(-0.03, 1.03)
        ax.set_ylim(-0.03, 1.03)
        ax.set_xticks([])
        ax.set_yticks([])
        ax.set_title(SHORT_NAMES.get(name, name), fontsize=8.5, pad=3)
        axin = ax.inset_axes(quiet_corner(X, Y, size=0.30))
        axin.scatter(coords[:, 0], coords[:, 1], c=bins, cmap=cmap, norm=norm,
                     marker="o", s=2.5, alpha=0.8, linewidths=0)
        axin.set_xticks([])
        axin.set_yticks([])
        for s in axin.spines.values():
            s.set_linewidth(0.4)
    sm = plt.cm.ScalarMappable(cmap=cmap, norm=norm)
    cb = fig.colorbar(sm, ax=fig.axes, ticks=np.arange(6), pad=0.015, aspect=28, shrink=0.9)
    cb.ax.set_yticklabels(BIN_LABELS, fontsize=6)
    cb.set_label("run time bin", fontsize=7)
    fig.suptitle("BOFuzz learn-mode: density-equalized PCA (crowded expanded, gaps compressed; insets: linear)",
                 fontsize=8)
    save_fig(fig, "all_targets_learn_vector_zoom")


if __name__ == "__main__":
    main()
