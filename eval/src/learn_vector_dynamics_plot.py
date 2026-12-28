#!/usr/bin/env python3
"""Dynamic views of BOFuzz learn-mode TPE vector drift over time.

Reads eval/data/bofuzz_learn_window_vectors.csv (one row per window).
Four views per target, all paper-oriented (tight layout, PDF+SVG; GIF for
the animation):

  (a) heatmap    : 16 features x windows, color = weight (no info loss)
  (b) trajectory : PCA 2D path connected in window order, arrows = direction,
                   color = 2h time bin
  (c) stacked    : simplex stacked-area (weights sum to 1), composition flow
  (d) animation  : GIF bar-chart evolution of the 16 weights per window

Outputs eval/results/learn/<target>_learn_{heatmap,trajectory,stacked}.{pdf,svg}
and <target>_learn_dynamics.gif, plus all_targets_learn_heatmap.{pdf,svg}.

Usage:
  python3 eval/src/learn_vector_dynamics_plot.py [--target NAME] [--no-gif]
"""

import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.collections import LineCollection
from matplotlib.colors import BoundaryNorm, ListedColormap

ROOT = Path(__file__).resolve().parent.parent
VECTORS_CSV = ROOT / "data" / "bofuzz_learn_window_vectors.csv"
OUT_DIR = ROOT / "results" / "learn"

WINDOW_SECS = 600
BIN_LABELS = [f"{3*i}–{3*i+3}h" for i in range(8)]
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
            targets.setdefault(r["target"], []).append(
                (int(r["window_id"]), [float(r[k]) for k in FEATURE_NAMES]))
    for pts in targets.values():
        pts.sort(key=lambda p: p[0])
    return targets


def hours(windows):
    return np.asarray(windows) * WINDOW_SECS / 3600.0


def bin_of(window):
    return min(7, int(window * WINDOW_SECS / 3600 // 3))


def time_cmap_norm():
    cmap = ListedColormap(plt.get_cmap("viridis")(np.linspace(0.15, 0.95, 8)))
    norm = BoundaryNorm(np.arange(9) - 0.5, 8)
    return cmap, norm


def save_fig(fig, stem):
    for ext in ("pdf", "svg"):
        fig.savefig(OUT_DIR / f"{stem}.{ext}", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)
    print(f"saved {stem}.{{pdf,svg}}")


def heatmap(name, windows, W, ax=None, colorbar=True, title_fs=9, vmax=None):
    own = ax is None
    if own:
        fig, ax = plt.subplots(figsize=(7.2, 2.9), layout="constrained")
    t = hours(windows)
    if vmax is None:
        vmax = float(np.ceil(W.max() * 20) / 20)
    im = ax.imshow(W.T, aspect="auto", origin="lower", cmap="viridis",
                   vmin=0, vmax=vmax,
                   extent=(t[0] - WINDOW_SECS / 7200, t[-1] + WINDOW_SECS / 7200, -0.5, 15.5),
                   interpolation="nearest")
    ax.set_yticks(range(16), SHORT, fontsize=6.5)
    ax.set_xlabel("run time (h)", fontsize=8, labelpad=2)
    ax.tick_params(axis="x", labelsize=7, length=2.5)
    ax.tick_params(axis="y", length=0)
    if own:
        ax.set_title(f"{SHORT_NAMES.get(name, name)} — feature weights over time",
                     fontsize=title_fs, pad=4)
        cb = fig.colorbar(im, ax=ax, pad=0.015, aspect=14)
        cb.set_label("weight", fontsize=7, labelpad=2)
        cb.ax.tick_params(labelsize=6.5, length=2)
        return fig
    return im


def pca(X):
    Xc = X - X.mean(0)
    _, s, Vt = np.linalg.svd(Xc, full_matrices=False)
    ev = s**2 / (s**2).sum()
    return Xc @ Vt[:2].T, ev[:2]


def trajectory(name, windows, W):
    coords, ev = pca(W)
    lo, hi = coords.min(0), coords.max(0)
    span = np.where(hi - lo > 0, hi - lo, 1.0)
    w = 4.6
    h = float(np.clip(w * span[1] / span[0], 2.3, 4.6))
    fig, ax = plt.subplots(figsize=(w + 0.9, h + 0.75), layout="constrained")
    cmap, norm = time_cmap_norm()
    bins = np.array([bin_of(w_) for w_ in windows])
    segs = np.stack([coords[:-1], coords[1:]], axis=1)
    lc = LineCollection(segs, cmap=cmap, norm=norm, linewidths=1.5, alpha=0.9)
    lc.set_array(bins[:-1])
    ax.add_collection(lc)
    # direction arrows every ~2h
    step = max(1, len(windows) // 12)
    for i in range(step, len(windows) - 1, step):
        d = coords[i + 1] - coords[i]
        if np.hypot(*d) > 1e-9:
            ax.annotate("", xy=coords[i + 1], xytext=coords[i],
                        arrowprops=dict(arrowstyle="-|>", color="black", lw=0.8,
                                        mutation_scale=9))
    ax.scatter(*coords[0], marker="o", s=55, c="lime", edgecolors="black",
               linewidths=0.6, zorder=5, label="start")
    ax.scatter(*coords[-1], marker="X", s=70, c="red", edgecolors="black",
               linewidths=0.6, zorder=5, label="end")
    pad = 0.06
    ax.set_xlim(lo[0] - pad * span[0], hi[0] + pad * span[0])
    ax.set_ylim(lo[1] - pad * span[1], hi[1] + pad * span[1])
    ax.set_aspect("equal", adjustable="box")
    ax.set_xlabel(f"PC1 ({ev[0]:.1%})", fontsize=8, labelpad=2)
    ax.set_ylabel(f"PC2 ({ev[1]:.1%})", fontsize=8, labelpad=2)
    ax.tick_params(labelsize=7, length=2.5)
    ax.grid(alpha=0.15, linewidth=0.4)
    ax.set_title(f"{SHORT_NAMES.get(name, name)} — PCA trajectory (arrows = drift direction)",
                 fontsize=9, pad=4)
    ax.legend(fontsize=7, loc="best", framealpha=0.9)
    sm = plt.cm.ScalarMappable(cmap=cmap, norm=norm)
    cb = fig.colorbar(sm, ax=ax, ticks=np.arange(8), shrink=0.92, pad=0.02, aspect=18)
    cb.ax.set_yticklabels(BIN_LABELS, fontsize=6.5)
    cb.set_label("run time bin", fontsize=7, labelpad=2)
    cb.ax.tick_params(length=2, labelsize=6.5)
    return fig


def stacked(name, windows, W):
    fig, ax = plt.subplots(figsize=(7.2, 3.1), layout="constrained")
    t = hours(windows)
    colors = plt.get_cmap("tab20")(np.arange(16))
    ax.stackplot(t, W.T, colors=colors, linewidth=0, alpha=0.95)
    ax.set_xlim(t[0], t[-1])
    ax.set_ylim(0, 1)
    ax.set_xlabel("run time (h)", fontsize=8, labelpad=2)
    ax.set_ylabel("cumulative weight", fontsize=8, labelpad=2)
    ax.tick_params(labelsize=7, length=2.5)
    ax.set_title(f"{SHORT_NAMES.get(name, name)} — simplex composition flow (16 features)",
                 fontsize=9, pad=4)
    handles = [plt.Rectangle((0, 0), 1, 1, fc=colors[i]) for i in range(16)]
    ax.legend(handles, SHORT, fontsize=6, ncol=2, loc="center left",
              bbox_to_anchor=(1.01, 0.5), frameon=False, handlelength=1.2,
              columnspacing=0.8, labelspacing=0.35)
    return fig


def animation(name, windows, W, stem):
    from matplotlib.animation import FuncAnimation, PillowWriter
    colors = plt.get_cmap("tab20")(np.arange(16))
    xmax = float(np.ceil(W.max() * 20) / 20)
    fig, ax = plt.subplots(figsize=(6.4, 4.2), layout="constrained")
    ypos = np.arange(16)[::-1]
    bars = ax.barh(ypos, W[0], color=colors, height=0.72, edgecolor="black", linewidth=0.3)
    texts = [ax.text(W[0, i] + xmax * 0.01, ypos[i], f"{W[0, i]:.3f}",
                     va="center", fontsize=6.5) for i in range(16)]
    ax.set_yticks(ypos, SHORT, fontsize=7)
    ax.set_xlim(0, xmax * 1.12)
    ax.set_xlabel("feature weight", fontsize=8)
    ax.tick_params(axis="x", labelsize=7)
    ax.tick_params(axis="y", length=0)
    title = ax.set_title("", fontsize=9, pad=6)
    ax.grid(axis="x", alpha=0.2, linewidth=0.4)

    def update(k):
        for i, b in enumerate(bars):
            b.set_width(W[k, i])
            texts[i].set_x(W[k, i] + xmax * 0.01)
            texts[i].set_text(f"{W[k, i]:.3f}")
        title.set_text(f"{SHORT_NAMES.get(name, name)} — window {windows[k]} "
                       f"(t = {windows[k]*WINDOW_SECS/3600:.1f} h)")
        return bars

    anim = FuncAnimation(fig, update, frames=len(windows), interval=120, blit=False)
    out = OUT_DIR / f"{stem}.gif"
    anim.save(out, writer=PillowWriter(fps=8))
    plt.close(fig)
    print(f"saved {stem}.gif")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default=None)
    parser.add_argument("--no-gif", action="store_true")
    args = parser.parse_args()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    targets = load_data()
    names = [args.target] if args.target else list(targets)

    heat_panels = []
    for name in names:
        windows = [w for w, _ in targets[name]]
        W = np.array([v for _, v in targets[name]])
        save_fig(heatmap(name, windows, W), f"{name}_learn_heatmap")
        save_fig(trajectory(name, windows, W), f"{name}_learn_trajectory")
        save_fig(stacked(name, windows, W), f"{name}_learn_stacked")
        if not args.no_gif:
            animation(name, windows, W, f"{name}_learn_dynamics")
        heat_panels.append((name, windows, W))

    if args.target:
        return
    fig = plt.figure(figsize=(7.5, 5.4), layout="constrained")
    gs = fig.add_gridspec(2, 3, wspace=0.22, hspace=0.32)
    vmax = float(np.ceil(max(W.max() for _, _, W in heat_panels) * 20) / 20)
    ims = []
    for i, (name, windows, W) in enumerate(heat_panels):
        ax = fig.add_subplot(gs[i // 3, i % 3])
        ims.append(heatmap(name, windows, W, ax=ax, colorbar=False, vmax=vmax))
        ax.set_title(SHORT_NAMES.get(name, name), fontsize=8.5, pad=3)
        ax.set_xlabel("run time (h)", fontsize=7, labelpad=1)
        ax.tick_params(axis="x", labelsize=6)
        ax.tick_params(axis="y", labelsize=5.5)
    cb = fig.colorbar(ims[-1], ax=fig.axes, pad=0.015, aspect=30, shrink=0.9)
    cb.set_label("weight", fontsize=7)
    cb.ax.tick_params(labelsize=6)
    fig.suptitle("BOFuzz learn-mode: feature weight evolution (16 features x windows)", fontsize=9)
    save_fig(fig, "all_targets_learn_heatmap")


if __name__ == "__main__":
    main()
