#!/usr/bin/env python3
"""Create a publication-ready 2x3 composite frontier feature-evolution heatmap.

Reads full-precision frontier snapshots from corpus archives and writes a single
2x3 vector PDF/SVG figure matching the width and visual grammar of Figs. 4 and 5.

Input : frontier experiment corpus archives (frontier_snapshots/*.json)
Output:
  eval/results/frontier/frontier_features_heatmap_2x3.{pdf,svg}       (f_next)
  eval/results/frontier/prev_frontier_features_heatmap_2x3.{pdf,svg}  (f_prev)

Usage:
  python3 eval/src/frontier_features_heatmap.py \
      [--exp /home/zym/fuzzbench/experiment-data/bofuzz-frontier-24h] \
      [--bin-min 120] [--raw] [--targets ...]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import tarfile
import warnings
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import Rectangle
from matplotlib.ticker import MaxNLocator
from matplotlib.transforms import blended_transform_factory

EVAL_DIR = Path(__file__).resolve().parents[1]
OUTPUT_DIR = EVAL_DIR / "results" / "frontier"
DEFAULT_EXP = "/home/zym/fuzzbench/experiment-data/bofuzz-frontier-24h"

# True:  0.0 -> 浅色, 1.0 -> 深绿（符合常规论文阅读直觉）
# False: 0.0 -> 深绿, 1.0 -> 浅色（保留原脚本方向）
HIGH_IS_DARK = True

BENCH = [
    "freetype2_ftfuzzer", "curl_curl_fuzzer_http", "harfbuzz_hb-shape-fuzzer",
    "mbedtls_fuzz_dtlsclient", "lcms_cms_transform_fuzzer", "openthread_ot-ip6-send-fuzzer",
]
SHORT = {
    "freetype2_ftfuzzer": "freetype2", "curl_curl_fuzzer_http": "curl",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz", "mbedtls_fuzz_dtlsclient": "mbedtls",
    "lcms_cms_transform_fuzzer": "lcms", "openthread_ot-ip6-send-fuzzer": "openthread",
}

# 与 Fig. 4 / 5 / 7 保持一致的 11.4 in 宽度
FIGURE_SIZE = (11.4, 6.2)
LAYOUT_KW = dict(left=0.075, right=0.985, bottom=0.095, top=0.805, wspace=0.09, hspace=0.28)

_PALETTE_LIGHT_TO_DARK = [
    "#f7fbf8",  # 极浅白绿（柔和不刺眼）
    "#d7f0dc",  # 薄荷浅绿
    "#9ed9b0",  # 清新嫩绿
    "#54b27d",  # 翠绿
    "#1f8254",  # 森林绿
    "#0c4d32",  # 深松绿
]


def get_colormap() -> LinearSegmentedColormap:
    colors = _PALETTE_LIGHT_TO_DARK if HIGH_IS_DARK else list(reversed(_PALETTE_LIGHT_TO_DARK))
    cmap = LinearSegmentedColormap.from_list("bofuzz_green", colors, N=256)
    cmap.set_bad("#eef2f6")
    return cmap


def collect(corpus_dir: str) -> list[dict]:
    snaps = {}
    for arch in sorted(glob.glob(os.path.join(corpus_dir, "corpus-archive-*.tar.gz"))):
        try:
            with tarfile.open(arch, "r:gz") as tar:
                for m in tar.getmembers():
                    if m.isfile() and "frontier_snapshots" in m.name and m.name.endswith(".json"):
                        f = tar.extractfile(m)
                        if f:
                            try:
                                d = json.load(f)
                            except Exception:
                                continue
                            if "index" in d:
                                snaps[d["index"]] = d
        except (tarfile.TarError, OSError):
            pass
    return [snaps[i] for i in sorted(snaps)]


def build(snaps: list[dict]):
    names = snaps[-1]["feature_names"]
    T = len(snaps)
    P = np.full((len(names), T), np.nan)
    N = np.full((len(names), T), np.nan)
    hours = np.array([d["elapsed_secs"] / 3600.0 for d in snaps])
    for t, d in enumerate(snaps):
        if d["f_prev"]:
            P[:, t] = np.mean([v for _, v in d["f_prev"]], axis=0)
        if d["f_next"]:
            N[:, t] = np.mean([v for _, v in d["f_next"]], axis=0)
    return names, hours, P, N


def bin_data(hours: np.ndarray, P: np.ndarray, N: np.ndarray, bin_min: int):
    bw = bin_min / 60.0
    idx = np.floor(hours / bw + 1e-9).astype(int)
    nb = int(idx.max()) + 1
    Pb = np.full((P.shape[0], nb), np.nan)
    Nb = np.full((N.shape[0], nb), np.nan)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        for b in range(nb):
            m = idx == b
            if m.any():
                Pb[:, b] = np.nanmean(P[:, m], axis=1)
                Nb[:, b] = np.nanmean(N[:, m], axis=1)
    xedges = np.arange(nb + 1) * bw
    return xedges, Pb, Nb


def short_labels(nf: int) -> list[str]:
    return [f"I{i}" for i in range(8)] + [f"S{i}" for i in range(nf - 8)]


def rownorm(M: np.ndarray) -> np.ndarray:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        lo = np.nanmin(M, axis=1, keepdims=True)
        hi = np.nanmax(M, axis=1, keepdims=True)
    span = np.where((hi - lo) < 1e-12, 1.0, hi - lo)
    return (M - lo) / span


def add_group_brackets(ax: plt.Axes, nf: int) -> None:
    """Draw subtle Inst. / Struct. vertical brackets on the leftmost column."""
    trans = blended_transform_factory(ax.transAxes, ax.transData)
    groups = [(0.25, 7.75, "Inst."), (8.25, nf - 0.25, "Struct.")]
    bx, tick_dx, tx = -0.112, 0.016, -0.152
    for y0, y1, label in groups:
        ax.plot(
            [bx + tick_dx, bx, bx, bx + tick_dx],
            [y0, y0, y1, y1],
            transform=trans, color="#94a3b8", linewidth=0.9, clip_on=False,
        )
        ax.text(
            tx, (y0 + y1) / 2.0, label,
            transform=trans, rotation=90, ha="center", va="center",
            fontsize=8.5, fontweight="semibold", color="#475569", clip_on=False,
        )


def make_composite_figure(
    items: list[tuple[str, np.ndarray, np.ndarray, int]],
    vmin: float,
    vmax: float,
    cbar_label: str,
    raw: bool,
    out_stem: str,
) -> list[str]:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.labelsize": 11.5,
        "xtick.labelsize": 9.5,
        "ytick.labelsize": 8.0,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.facecolor": "white",
        "xtick.color": "#334155",
        "ytick.color": "#334155",
        "text.color": "#1e293b",
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "svg.fonttype": "none",
    })

    fig, axes = plt.subplots(2, 3, figsize=FIGURE_SIZE, squeeze=False)
    cmap = get_colormap()
    letters = "abcdef"
    last_mesh = None

    for idx in range(6):
        r, c = divmod(idx, 3)
        ax = axes[r, c]
        if idx >= len(items):
            ax.set_visible(False)
            continue

        bench, xedges, M, nf = items[idx]
        yedges = np.arange(nf + 1)

        # 纯矢量渲染（去掉 set_rasterized），缩放至任意倍率都清晰锐利
        mesh = ax.pcolormesh(
            xedges, yedges, M,
            cmap=cmap, vmin=vmin, vmax=vmax,
            edgecolors="white", linewidth=0.65, shading="flat",
        )
        last_mesh = mesh

        # I0–I7 与 S0–S7 之间的分组白带
        ax.axhline(8, color="white", linewidth=2.8, zorder=5)

        # 极细外边框，避免浅色/白色单元格边缘消失在白底中
        frame = Rectangle(
            (xedges[0], 0), xedges[-1] - xedges[0], nf,
            fill=False, edgecolor="#cbd5e1", linewidth=0.85, zorder=6, clip_on=False,
        )
        ax.add_patch(frame)

        ax.set_xlim(xedges[0], xedges[-1])
        ax.set_ylim(nf, 0)
        for spine in ax.spines.values():
            spine.set_visible(False)

        ax.set_title(f"({letters[idx]}) {SHORT.get(bench, bench)}",
                     fontsize=12.0, fontweight="semibold", pad=6, color="#0f172a")

        # 仅底行显示时间刻度标签
        step = 4 if xedges[-1] >= 12 else 2
        xticks = np.arange(0, xedges[-1] + 0.01, step)
        ax.set_xticks(xticks)
        if r == 1:
            ax.tick_params(axis="x", length=3, width=0.8, pad=4, labelbottom=True)
        else:
            ax.tick_params(axis="x", length=0, labelbottom=False)

        # 仅最左列显示 I0–S7 标签与 Inst./Struct. 分组括号
        ax.set_yticks(np.arange(nf) + 0.5)
        if c == 0:
            ax.set_yticklabels(short_labels(nf), fontsize=8.0, fontweight="medium")
            ax.tick_params(axis="y", length=0, pad=3.5)
            add_group_brackets(ax, nf)
        else:
            ax.tick_params(axis="y", length=0, labelleft=False)

    fig.subplots_adjust(**LAYOUT_KW)

    # 顶部居中共享横向色条
    if last_mesh is not None:
        cax = fig.add_axes([0.30, 0.905, 0.40, 0.023])
        cb = fig.colorbar(last_mesh, cax=cax, orientation="horizontal")
        if not raw:
            cb.set_ticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
            cb.set_ticklabels(["0.0", "0.2", "0.4", "0.6", "0.8", "1.0"])
        else:
            cb.locator = MaxNLocator(nbins=6)
            cb.update_ticks()
        cb.outline.set_edgecolor("#cbd5e1")
        cb.outline.set_linewidth(0.75)
        cb.ax.tick_params(labelsize=9.0, length=2.5, width=0.75, pad=3, color="#475569")
        cb.ax.set_title(cbar_label, fontsize=10.5, fontweight="medium", pad=5, color="#1e293b")

    fig.supxlabel("Time (hours)", fontsize=11.5, fontweight="semibold", y=0.025, color="#0f172a")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    saved = []
    for ext in ("pdf", "svg"):
        path = OUTPUT_DIR / f"{out_stem}.{ext}"
        fig.savefig(path, dpi=300, facecolor="white")
        saved.append(str(path))
        print(f"[INFO] wrote {path}")
    plt.close(fig)
    return saved


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exp", default=DEFAULT_EXP)
    ap.add_argument("--bin-min", type=int, default=120, help="time bin width in minutes (default 120 = 2 h)")
    ap.add_argument("--raw", action="store_true", help="plot absolute values instead of row-normalized [0, 1]")
    ap.add_argument("--targets", nargs="*", default=BENCH)
    args = ap.parse_args()

    prev_items, next_items = [], []
    global_max = 0.0
    for b in args.targets:
        tdirs = sorted(glob.glob(os.path.join(args.exp, "experiment-folders", f"{b}-bofuzz", "trial-*")))
        if not tdirs:
            print(f"[skip] {b}: no trial")
            continue
        snaps = collect(os.path.join(tdirs[0], "corpus"))
        if not snaps:
            print(f"[skip] {b}: no snapshots")
            continue
        names, hours, P, N = build(snaps)
        xedges, Pb, Nb = bin_data(hours, P, N, args.bin_min)
        if args.raw:
            finite_vals = np.concatenate([Pb[np.isfinite(Pb)], Nb[np.isfinite(Nb)]])
            if finite_vals.size:
                global_max = max(global_max, float(finite_vals.max()))
        else:
            Pb, Nb = rownorm(Pb), rownorm(Nb)
        prev_items.append((b, xedges, Pb, len(names)))
        next_items.append((b, xedges, Nb, len(names)))
        print(f"[ok] {b}: {len(snaps)} windows loaded")

    if not next_items:
        raise SystemExit("No valid frontier snapshot data found.")

    if args.raw:
        vmin, vmax = 0.0, max(global_max, 1e-6)
        cbar_label = "Mean static feature value"
    else:
        vmin, vmax = 0.0, 1.0
        cbar_label = "Per-feature normalized mean (0–1)"

    make_composite_figure(next_items, vmin, vmax, cbar_label, args.raw, "frontier_features_heatmap_2x3")
    make_composite_figure(prev_items, vmin, vmax, cbar_label, args.raw, "prev_frontier_features_heatmap_2x3")


if __name__ == "__main__":
    main()