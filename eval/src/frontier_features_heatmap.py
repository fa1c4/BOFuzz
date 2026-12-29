#!/usr/bin/env python3
"""Generate six independent frontier-feature heatmaps.

Input
  <repository>/eval/data/frontier_features_distribution.csv

Output
  <repository>/eval/results/frontier/<target>_frontier_heatmap.pdf
  <repository>/eval/results/frontier/<target>_frontier_heatmap.svg

This program deliberately does not create a combined 3x2 figure.
"""
from __future__ import annotations

import ast
import hashlib
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

EVAL_DIR = Path(__file__).resolve().parents[1]
INPUT = EVAL_DIR / "data" / "frontier_features_distribution.csv"
OUTPUT_DIR = EVAL_DIR / "results" / "frontier"

TARGETS = [
    "freetype2_ftfuzzer",
    "curl_curl_fuzzer_http",
    "harfbuzz_hb-shape-fuzzer",
    "mbedtls_fuzz_dtlsclient",
    "lcms_cms_transform_fuzzer",
    "openthread_ot-ip6-send-fuzzer",
]
SHORT_NAMES = {
    "freetype2_ftfuzzer": "freetype2",
    "curl_curl_fuzzer_http": "curl",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz",
    "mbedtls_fuzz_dtlsclient": "mbedtls",
    "lcms_cms_transform_fuzzer": "lcms",
    "openthread_ot-ip6-send-fuzzer": "openthread",
}
FEATURE_NAMES = [
    "I0", "I1", "I2", "I3", "I4", "I5", "I6", "I7",
    "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7",
]


def parse_distribution(value: object) -> list[float]:
    vector = ast.literal_eval(str(value))
    if not isinstance(vector, (list, tuple)) or len(vector) != 16:
        raise ValueError("features_distribution must contain exactly 16 values")
    return [float(item) for item in vector]


def main() -> None:
    if not INPUT.is_file():
        raise FileNotFoundError(f"Missing input CSV: {INPUT}")

    digest = hashlib.sha256(INPUT.read_bytes()).hexdigest()
    df = pd.read_csv(INPUT)
    required = {"target", "window_id", "features_distribution"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns in {INPUT}: {sorted(missing)}")

    print(f"[INFO] input={INPUT}")
    print(f"[INFO] sha256={digest}")
    print(f"[INFO] rows={len(df)}, targets={df['target'].nunique()}")
    print("[INFO] using column=features_distribution, not frontier_set")

    selected = df[df["target"].isin(TARGETS)].copy()
    missing_targets = sorted(set(TARGETS) - set(selected["target"]))
    if missing_targets:
        raise ValueError(f"Missing targets: {missing_targets}")

    matrices: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    global_max = 0.0
    for target in TARGETS:
        part = selected[selected["target"] == target].sort_values("window_id")
        windows = part["window_id"].to_numpy(dtype=float)
        matrix = np.asarray([parse_distribution(v) for v in part["features_distribution"]], dtype=float)
        matrices[target] = (windows, matrix)
        global_max = max(global_max, float(np.nanmax(matrix)))
        print(f"[INFO] {SHORT_NAMES[target]} rows={len(part)} shape={matrix.shape}")

    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none"})
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    for target in TARGETS:
        windows, matrix = matrices[target]
        x0 = windows.min() * 600.0 / 3600.0
        x1 = (windows.max() + 1.0) * 600.0 / 3600.0

        fig, ax = plt.subplots(figsize=(4.4, 3.7))
        image = ax.imshow(
            matrix.T,
            origin="lower",
            aspect="auto",
            interpolation="nearest",
            extent=[x0, x1, -0.5, 15.5],
            cmap="YlGnBu",
            vmin=0.0,
            vmax=global_max,
        )
        ax.set_title(SHORT_NAMES[target], fontsize=11)
        ax.set_xlabel("Runtime (h)", fontsize=9)
        ax.set_ylabel("Frontier feature", fontsize=9)
        ax.set_xticks([0, 6, 12, 18, 24])
        ax.set_yticks(range(16), FEATURE_NAMES)
        ax.tick_params(axis="both", labelsize=7, length=2)
        ax.grid(axis="x", color="white", alpha=0.35, linewidth=0.5)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

        colorbar = fig.colorbar(image, ax=ax, pad=0.025, aspect=20)
        colorbar.set_label("Feature distribution", fontsize=8)
        colorbar.ax.tick_params(labelsize=7, length=2)
        fig.tight_layout()

        stem = f"{SHORT_NAMES[target]}_frontier_heatmap"
        for extension in ("pdf", "svg"):
            output = OUTPUT_DIR / f"{stem}.{extension}"
            fig.savefig(output, bbox_inches="tight", pad_inches=0.03, facecolor="white")
            print(f"[INFO] wrote {output}")
        plt.close(fig)


if __name__ == "__main__":
    main()
