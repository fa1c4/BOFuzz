#!/usr/bin/env python3
"""Create the six-target BOFuzz learn-vector PCA scatter in a 3x2 layout."""
from __future__ import annotations
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import BoundaryNorm, ListedColormap
from data_io import read_csv

FEATURES = [
    "bb_instruction_count", "numeric_immediate_count", "string_literal_ref_count",
    "const_data_ref_count", "cmp_inst_count", "arith_bitwise_count", "mem_inst_count",
    "call_count", "cfg_in_degree", "cfg_out_degree", "static_descendant_count",
    "static_ancestor_count", "entry_depth", "loop_nesting_depth", "loop_boundary_flag", "centrality",
]
TARGETS = [
    "freetype2_ftfuzzer", "curl_curl_fuzzer_http", "harfbuzz_hb-shape-fuzzer",
    "mbedtls_fuzz_dtlsclient", "lcms_cms_transform_fuzzer", "openthread_ot-ip6-send-fuzzer",
]
SHORT = {"freetype2_ftfuzzer": "freetype2", "curl_curl_fuzzer_http": "curl",
         "harfbuzz_hb-shape-fuzzer": "harfbuzz", "mbedtls_fuzz_dtlsclient": "mbedtls",
         "lcms_cms_transform_fuzzer": "lcms", "openthread_ot-ip6-send-fuzzer": "openthread"}
WINDOW_SEC = 600
BIN_LABELS = ["0–4 h", "4–8 h", "8–12 h", "12–16 h", "16–20 h", "20–24 h"]


def pca(x: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    x = x - x.mean(axis=0)
    _, s, vt = np.linalg.svd(x, full_matrices=False)
    explained = (s * s) / max((s * s).sum(), 1e-12)
    return x @ vt[:2].T, explained[:2]


def warp(values: np.ndarray) -> tuple[np.ndarray, callable]:
    unique, counts = np.unique(values, return_counts=True)
    if len(unique) == 1:
        return np.full_like(values, 0.5, dtype=float), lambda _: unique[0]
    mid = (np.cumsum(counts) - counts / 2) / len(values)
    linear = (unique - unique[0]) / (unique[-1] - unique[0])
    display = 0.85 * mid + 0.15 * linear
    return np.interp(values, unique, display), lambda x: np.interp(x, display, unique)


def time_bin(window: np.ndarray) -> np.ndarray:
    return np.minimum(5, (window * WINDOW_SEC // 14400).astype(int))


def main() -> None:
    df = read_csv("bofuzz_learn_window_vectors.csv")
    required = {"target", "window_id", *FEATURES}
    missing = required - set(df.columns)
    if missing:
        raise SystemExit(f"Missing columns: {sorted(missing)}")
    df = df[df.target.isin(TARGETS)].copy()
    if set(TARGETS) - set(df.target):
        raise SystemExit(f"Missing targets: {sorted(set(TARGETS) - set(df.target))}")

    cmap = ListedColormap(["#d73027", "#fc8d59", "#fee08b", "#91cf60", "#1a9850", "#4575b4"])
    norm = BoundaryNorm(np.arange(7) - 0.5, 6)
    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none"})
    fig, axes = plt.subplots(3, 2, figsize=(7.8, 10.1), squeeze=False)
    letters = "abcdef"
    for i, target in enumerate(TARGETS):
        ax = axes[i // 2, i % 2]
        sub = df[df.target == target].sort_values("window_id")
        x = sub[FEATURES].to_numpy(float)
        coords, ev = pca(x)
        px, invx = warp(coords[:, 0]); py, invy = warp(coords[:, 1])
        bins = time_bin(sub.window_id.to_numpy(int))
        ax.scatter(px, py, c=bins, cmap=cmap, norm=norm, s=13, alpha=.82,
                   edgecolors="#222222", linewidths=.18)
        ax.set_xlim(-.04, 1.04); ax.set_ylim(-.04, 1.04)
        ticks = np.linspace(.1, .9, 5)
        ax.set_xticks(ticks, [f"{invx(t):.2f}" for t in ticks], fontsize=6)
        ax.set_yticks(ticks, [f"{invy(t):.2f}" for t in ticks], fontsize=6)
        ax.grid(alpha=.16, linewidth=.4)
        ax.set_title(f"({letters[i]}) {SHORT[target]}", fontsize=9, pad=3)
        ax.set_xlabel(f"PC1 ({ev[0]:.1%})", fontsize=7)
        ax.set_ylabel(f"PC2 ({ev[1]:.1%})", fontsize=7)
        ax.tick_params(length=2)
        ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)

        # Save this panel as an independent figure for LaTeX subfigures.
        one, one_ax = plt.subplots(figsize=(4.2, 3.5))
        one_ax.scatter(px, py, c=bins, cmap=cmap, norm=norm, s=22, alpha=.82,
                       edgecolors="#222222", linewidths=.25)
        one_ax.set_xlim(-.04, 1.04); one_ax.set_ylim(-.04, 1.04)
        one_ax.set_xticks(ticks, [f"{invx(t):.2f}" for t in ticks], fontsize=7)
        one_ax.set_yticks(ticks, [f"{invy(t):.2f}" for t in ticks], fontsize=7)
        one_ax.set_xlabel(f"PC1 ({ev[0]:.1%})", fontsize=8)
        one_ax.set_ylabel(f"PC2 ({ev[1]:.1%})", fontsize=8)
        one_ax.set_title(SHORT[target], fontsize=10)
        one_ax.grid(alpha=.16, linewidth=.4)
        one_ax.spines["top"].set_visible(False); one_ax.spines["right"].set_visible(False)
        one_cb = one.colorbar(plt.cm.ScalarMappable(cmap=cmap, norm=norm), ax=one_ax,
                              ticks=np.arange(6), pad=.02, aspect=18)
        one_cb.ax.set_yticklabels(BIN_LABELS, fontsize=6)
        one_cb.set_label("runtime", fontsize=7)
        one.tight_layout()
        individual_dir = Path(__file__).resolve().parent.parent / "results" / "learn"
        individual_dir.mkdir(parents=True, exist_ok=True)
        for ext in ("pdf", "svg"):
            one.savefig(individual_dir / f"{SHORT[target]}_learn_scatter.{ext}",
                        bbox_inches="tight", pad_inches=.03, facecolor="white")
        plt.close(one)




if __name__ == "__main__":
    main()
