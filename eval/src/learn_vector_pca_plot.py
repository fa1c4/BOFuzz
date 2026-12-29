#!/usr/bin/env python3
"""Create a publication-ready 2x3 composite BOFuzz TPE-vector PCA scatter figure.

Matches the 11.4 in width and visual grammar of Figs. 4, 5, and 6.
Output: eval/results/learn/learn_vector_pca_2x3.{pdf,svg}
"""
from __future__ import annotations

from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.cm import ScalarMappable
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
SHORT = {
    "freetype2_ftfuzzer": "freetype2", "curl_curl_fuzzer_http": "curl",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz", "mbedtls_fuzz_dtlsclient": "mbedtls",
    "lcms_cms_transform_fuzzer": "lcms", "openthread_ot-ip6-send-fuzzer": "openthread",
}
WINDOW_SEC = 600
BIN_LABELS = ["0–4 h", "4–8 h", "8–12 h", "12–16 h", "16–20 h", "20–24 h"]

# 暖亮(早期) -> 冷深(后期)：高白底对比度、色盲友好、灰度打印仍可区分时序
BIN_COLORS = [
    "#EAB308",  # 0–4 h  暖琥珀金
    "#EB7B42",  # 4–8 h  珊瑚橙
    "#C84664",  # 8–12 h 玫瑰红
    "#824B91",  # 12–16 h 皇家紫
    "#3B649D",  # 16–20 h 钴蓝
    "#19345C",  # 20–24 h 深午夜蓝
]

# 显示选项（按需一键开关）
USE_WARP = True          # True: 沿用原脚本 rank-blended 展宽密集簇；False: 严格线性 PCA 坐标
SHOW_TRAJECTORY = True   # True: 叠加各 4h 阶段的中位数菱形质心与极细虚线轨迹

# 与 Fig. 4 / 5 / 6 保持一致的 11.4 in 宽度
FIGURE_SIZE = (11.4, 6.2)
LAYOUT_KW = dict(left=0.075, right=0.985, bottom=0.095, top=0.805, wspace=0.28, hspace=0.45)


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


def fmt_tick(val: float) -> str:
    if abs(val) < 0.005:
        val = 0.0
    return f"{val:.2f}"


def clean_warped_ticks(inv_fn, raw_vals: np.ndarray) -> tuple[list[float], list[str]]:
    seen, pos, labels = set(), [], []
    for t in raw_vals:
        s = fmt_tick(float(inv_fn(t)))
        if s not in seen:
            seen.add(s)
            pos.append(float(t))
            labels.append(s)
    return pos, labels


def annotate_overlap(ax: plt.Axes, px: np.ndarray, py: np.ndarray) -> None:
    """When >= 30% of windows sit at the exact same coordinate (e.g., freetype2), label it."""
    n = len(px)
    if n == 0:
        return
    pairs = np.round(np.column_stack([px, py]), 6)
    uniq, counts = np.unique(pairs, axis=0, return_counts=True)
    top_idx = int(np.argmax(counts))
    top_count = int(counts[top_idx])
    if top_count < max(10, int(0.30 * n)):
        return
    ux, uy = uniq[top_idx]
    ax.annotate(
        f"{top_count}/{n} windows\nidentical vector",
        xy=(ux, uy),
        xytext=(ux + 0.22 if ux < 0.55 else ux - 0.22, uy + 0.20 if uy < 0.65 else uy - 0.22),
        xycoords="axes fraction" if not USE_WARP else "data",
        textcoords="axes fraction" if not USE_WARP else "data",
        ha="center", va="center",
        fontsize=7.6, color="#334155",
        bbox=dict(boxstyle="round,pad=0.28", facecolor="#f8fafc", edgecolor="#cbd5e1", linewidth=0.7, alpha=0.95),
        arrowprops=dict(arrowstyle="->", color="#64748b", linewidth=0.8, shrinkA=2, shrinkB=5),
        zorder=6,
    )


def main() -> None:
    df = read_csv("bofuzz_learn_window_vectors.csv")
    required = {"target", "window_id", *FEATURES}
    missing = required - set(df.columns)
    if missing:
        raise SystemExit(f"Missing columns: {sorted(missing)}")
    df = df[df.target.isin(TARGETS)].copy()
    if set(TARGETS) - set(df.target):
        raise SystemExit(f"Missing targets: {sorted(set(TARGETS) - set(df.target))}")

    cmap = ListedColormap(BIN_COLORS)
    norm = BoundaryNorm(np.arange(7) - 0.5, 6)

    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.labelsize": 9.8,
        "xtick.labelsize": 8.8,
        "ytick.labelsize": 8.8,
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
    letters = "abcdef"
    raw_ticks = np.array([0.12, 0.50, 0.88])

    for i, target in enumerate(TARGETS):
        ax = axes[i // 3, i % 3]
        sub = df[df.target == target].sort_values("window_id")
        x = sub[FEATURES].to_numpy(float)
        coords, ev = pca(x)
        bins = time_bin(sub.window_id.to_numpy(int))

        if USE_WARP:
            px, invx = warp(coords[:, 0])
            py, invy = warp(coords[:, 1])
            ax.set_xlim(-0.05, 1.05)
            ax.set_ylim(-0.05, 1.05)
            tx, lx = clean_warped_ticks(invx, raw_ticks)
            ty, ly = clean_warped_ticks(invy, raw_ticks)
            ax.set_xticks(tx, lx)
            ax.set_yticks(ty, ly)
        else:
            px, py = coords[:, 0], coords[:, 1]
            ax.locator_params(axis="both", nbins=4)

        # 精致网格在底层
        ax.grid(True, linestyle="--", linewidth=0.5, color="#cbd5e1", alpha=0.55)
        ax.set_axisbelow(True)

        # 主散点（按时间顺序绘制，柔和白边区分密集点）
        ax.scatter(
            px, py, c=bins, cmap=cmap, norm=norm,
            s=28, alpha=0.84, edgecolors="white", linewidths=0.40, zorder=2,
        )

        # 叠加每个 4 h 阶段的中位数质心与漂移轨迹
        if SHOW_TRAJECTORY:
            cx_list, cy_list, cb_list = [], [], []
            for b in range(6):
                m = bins == b
                if m.any():
                    cx_list.append(float(np.median(px[m])))
                    cy_list.append(float(np.median(py[m])))
                    cb_list.append(b)
            if len(cx_list) >= 2:
                ax.plot(
                    cx_list, cy_list,
                    color="#475569", linestyle="--", linewidth=1.0, alpha=0.50, zorder=3,
                )
            for cx, cy, b in zip(cx_list, cy_list, cb_list):
                ax.scatter(
                    [cx], [cy],
                    c=[BIN_COLORS[b]], marker="D", s=62,
                    edgecolors="white", linewidths=1.25, zorder=5,
                )

        # 自动标注高度重叠点（如 freetype2）
        if USE_WARP:
            annotate_overlap(ax, px, py)

        ax.set_title(f"({letters[i]}) {SHORT[target]}", fontsize=12.0, fontweight="semibold", pad=6, color="#0f172a")
        ax.set_xlabel(f"PC1 ({ev[0]:.1%})", fontsize=9.8, fontweight="medium", labelpad=3)
        ax.set_ylabel(f"PC2 ({ev[1]:.1%})", fontsize=9.8, fontweight="medium", labelpad=3)
        ax.tick_params(length=3.0, width=0.8, pad=3)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_color("#64748b")
        ax.spines["bottom"].set_color("#64748b")
        ax.spines["left"].set_linewidth(0.85)
        ax.spines["bottom"].set_linewidth(0.85)

    fig.subplots_adjust(**LAYOUT_KW)

    # 顶部居中共享分段式时间色条（带白色分段线）
    cax = fig.add_axes([0.26, 0.905, 0.48, 0.025])
    cb = fig.colorbar(ScalarMappable(cmap=cmap, norm=norm), cax=cax, orientation="horizontal")
    cb.set_ticks(np.arange(6))
    cb.set_ticklabels(BIN_LABELS)
    for sep in np.arange(0.5, 5.5, 1.0):
        cb.ax.axvline(sep, color="white", linewidth=1.8)
    cb.outline.set_edgecolor("#cbd5e1")
    cb.outline.set_linewidth(0.75)
    cb.ax.tick_params(labelsize=9.2, length=0, pad=4, color="#334155")
    cb.ax.set_title("Fuzzing runtime", fontsize=10.5, fontweight="medium", pad=5, color="#1e293b")

    out_dir = Path(__file__).resolve().parent.parent / "results" / "learn"
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "svg"):
        path = out_dir / f"learn_vector_pca_2x3.{ext}"
        fig.savefig(path, dpi=300, facecolor="white")
        print(f"[INFO] wrote {path}")
    plt.close(fig)


if __name__ == "__main__":
    main()