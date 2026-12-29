#!/usr/bin/env python3
"""Create the paper-ready RQ1 3x4 edge-coverage-over-time figure.

The script merges the current report CSVs, removes exact duplicate observations,
extends truncated runs to 24 h with their last observation, and writes vector
PDF/SVG output. It can be run from any directory after being placed in eval/src.

Output: eval/results/fuzzer_coverage_evaluation.{pdf,svg}
"""
from __future__ import annotations

import math
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from data_io import read_csv

FIGURE_NAME = "fuzzer_coverage_evaluation"
TRACE_END_SEC = 24 * 3600
TRACE_INTERVAL_SEC = 900
MIN_X_HOURS, MAX_X_HOURS = 0.25, 24.25
PLOT_STEP_SEC = 3600

ORDERED_FUZZERS = ["AFL++", "TortoiseFuzz", "K-Schd", "WingFuzz", "FunFuzz", "LibAFL", "BOFuzz"]
COLORS = {
    "AFL++": "#2ca02c", "TortoiseFuzz": "#17becf", "K-Schd": "#1f77b4",
    "WingFuzz": "#ff7f0e", "FunFuzz": "#9467bd", "LibAFL": "#8c564b",
    "BOFuzz": "#d62728",
}
MARKERS = {"AFL++": "o", "TortoiseFuzz": "p", "K-Schd": "^", "WingFuzz": "x",
           "FunFuzz": "*", "LibAFL": "s", "BOFuzz": "D"}
NAME_MAP = {
    "aflplusplus": "AFL++", "tortoisefuzz": "TortoiseFuzz",
    "kscheduler_libfuzzer": "K-Schd", "libfuzzer": "K-Schd",
    "wingfuzz": "WingFuzz", "funfuzz": "FunFuzz", "libafl": "LibAFL",
    "bofuzz": "BOFuzz",
}
TARGETS = [
    "bloaty_fuzz_target", "curl_curl_fuzzer_http", "mbedtls_fuzz_dtlsclient",
    "freetype2_ftfuzzer", "harfbuzz_hb-shape-fuzzer", "proj4_proj_crs_to_crs_fuzzer",
    "lcms_cms_transform_fuzzer", "openthread_ot-ip6-send-fuzzer",
    "zlib_zlib_uncompress_fuzzer", "re2_fuzzer", "sqlite3_ossfuzz", "vorbis_decode_fuzzer",
]
SHORT_NAMES = {
    "bloaty_fuzz_target": "bloaty", "curl_curl_fuzzer_http": "curl",
    "mbedtls_fuzz_dtlsclient": "mbedtls", "freetype2_ftfuzzer": "freetype2",
    "harfbuzz_hb-shape-fuzzer": "harfbuzz", "proj4_proj_crs_to_crs_fuzzer": "proj4",
    "lcms_cms_transform_fuzzer": "lcms", "openthread_ot-ip6-send-fuzzer": "openthread",
    "zlib_zlib_uncompress_fuzzer": "zlib", "re2_fuzzer": "re2",
    "sqlite3_ossfuzz": "sqlite3", "vorbis_decode_fuzzer": "vorbis",
}
INPUTS = [
    "bofuzz_report_data_alpha.csv", "bofuzz_report_data_beta.csv",
    "baselines_report_data_alpha.csv", "baselines_report_data_beta.csv",
    "baselines_report_data_gamma.csv",
]


def load_data() -> pd.DataFrame:
    frames = []
    for name in INPUTS:
        frame = read_csv(name)
        frames.append(frame)
        print(f"[INFO] loaded {name}: {frame.shape}")
    df = pd.concat(frames, ignore_index=True)
    required = {"fuzzer", "benchmark", "time", "edges_covered"}
    missing = required - set(df.columns)
    if missing:
        raise SystemExit(f"Missing required columns: {sorted(missing)}")
    df["time"] = pd.to_numeric(df["time"], errors="coerce")
    df["edges_covered"] = pd.to_numeric(df["edges_covered"], errors="coerce")
    df = df.dropna(subset=["time", "edges_covered"])
    df = df[df["fuzzer"].isin(NAME_MAP) & df["benchmark"].isin(TARGETS)].copy()
    df["fuzzer_norm"] = df["fuzzer"].map(NAME_MAP)
    dedup = [c for c in df.columns if c not in {"Unnamed: 0", "fuzzer"}]
    before = len(df)
    df = df.drop_duplicates(subset=dedup, keep="first")
    print(f"[INFO] removed {before - len(df)} exact duplicate observations")
    return forward_fill(df)


def run_columns(df: pd.DataFrame) -> list[str]:
    preferred = ["fuzzer_norm", "benchmark", "experiment", "time_started", "trial_id"]
    return [c for c in preferred if c in df.columns]


def forward_fill(df: pd.DataFrame) -> pd.DataFrame:
    additions = []
    groups = run_columns(df)
    if not groups:
        return df
    for _, run in df.groupby(groups, dropna=False, sort=False):
        last_idx = run["time"].idxmax()
        last_time = int(run.loc[last_idx, "time"])
        tail_times = np.arange(last_time + TRACE_INTERVAL_SEC, TRACE_END_SEC + 1, TRACE_INTERVAL_SEC)
        if len(tail_times) == 0:
            continue
        row = run.loc[[last_idx]].copy()
        tail = row.loc[row.index.repeat(len(tail_times))].reset_index(drop=True)
        tail["time"] = tail_times
        additions.append(tail)
    if additions:
        print(f"[INFO] forward-filled {len(additions)} runs with {sum(len(x) for x in additions)} points")
        return pd.concat([df, *additions], ignore_index=True)
    return df


def stats(frame: pd.DataFrame) -> pd.DataFrame:
    out = frame.groupby("time")["edges_covered"].agg(mean="mean", std="std").reset_index()
    out["std"] = out["std"].fillna(0.0)
    out = out.sort_values("time")
    out["time_hours"] = out["time"] / 3600.0
    return out


def sample_hourly(frame: pd.DataFrame) -> pd.DataFrame:
    s = stats(frame)
    s = s[(s.time >= MIN_X_HOURS * 3600) & (s.time <= MAX_X_HOURS * 3600)].copy()
    if s.empty:
        return s
    first = s.iloc[[0]]
    s["bucket"] = (s.time // PLOT_STEP_SEC) * PLOT_STEP_SEC
    sampled = s.groupby("bucket", as_index=False).tail(1)
    return pd.concat([first, sampled]).drop_duplicates("time").sort_values("time")


def baseline_at_start(frame: pd.DataFrame) -> float:
    vals = []
    start = MIN_X_HOURS * 3600
    for fuzzer in ORDERED_FUZZERS:
        s = stats(frame[frame.fuzzer_norm == fuzzer])
        if s.empty:
            continue
        pos = np.searchsorted(s.time.to_numpy(), start, side="left")
        if pos < len(s):
            vals.append(float(s.iloc[pos]["mean"]))
    return min(vals) if vals else 0.0


def main() -> None:
    df = load_data()
    targets = [t for t in TARGETS if t in set(df.benchmark)]
    if len(targets) != 12:
        raise SystemExit(f"Expected 12 RQ1 targets, found {len(targets)}: {targets}")

    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none"})
    fig, axes = plt.subplots(3, 4, figsize=(13.6, 9.1), squeeze=False)
    handles = {}
    letters = "abcdefghijkl"
    for idx, target in enumerate(targets):
        row, col = divmod(idx, 4)
        ax = axes[row, col]
        target_df = df[df.benchmark == target]
        for fuzzer in ORDERED_FUZZERS:
            s = sample_hourly(target_df[target_df.fuzzer_norm == fuzzer])
            if s.empty:
                continue
            color, marker = COLORS[fuzzer], MARKERS[fuzzer]
            line, = ax.plot(s.time_hours, s["mean"], color=color, marker=marker, markersize=2.6,
                            linewidth=1.0, label=fuzzer)
            ax.fill_between(s.time_hours, s["mean"] - s["std"], s["mean"] + s["std"],
                            color=color, alpha=0.14, linewidth=0)
            handles.setdefault(fuzzer, line)
        ax.set_title(f"({letters[idx]}) {SHORT_NAMES.get(target, target)}", fontsize=9, pad=3)
        ax.set_xlim(MIN_X_HOURS, MAX_X_HOURS)
        ax.set_xticks([4, 8, 12, 16, 20, 24])
        ax.tick_params(axis="both", labelsize=7, length=2)
        ax.grid(True, alpha=0.24, linewidth=0.5)
        ax.set_axisbelow(True)
        if col == 0:
            ax.set_ylabel("Edges covered", fontsize=8)
        if row == 2:
            ax.set_xlabel("Time (h)", fontsize=8)
        y0 = baseline_at_start(target_df)
        visible = target_df[(target_df.time >= MIN_X_HOURS * 3600) & (target_df.time <= MAX_X_HOURS * 3600)]
        ymax = float(visible.edges_covered.max()) if not visible.empty else y0 + 1
        ax.set_ylim(bottom=max(0, y0), top=max(ymax * 1.02, y0 + 1))
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    legend = fig.legend([handles[f] for f in ORDERED_FUZZERS if f in handles],
                        [f for f in ORDERED_FUZZERS if f in handles],
                        loc="upper center", bbox_to_anchor=(0.5, 0.985), ncol=7,
                        frameon=False, fontsize=8, handlelength=1.8, columnspacing=1.0)
    for handle in legend.legend_handles:
        handle.set_linewidth(1.7)
    fig.subplots_adjust(left=0.065, right=0.995, bottom=0.065, top=0.91,
                        wspace=0.23, hspace=0.34)
    out_dir = Path(__file__).resolve().parent.parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "svg"):
        path = out_dir / f"{FIGURE_NAME}.{ext}"
        fig.savefig(path, bbox_inches="tight", pad_inches=0.04, facecolor="white")
        print(f"[INFO] wrote {path}")
    plt.close(fig)


if __name__ == "__main__":
    main()
