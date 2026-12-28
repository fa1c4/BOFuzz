#!/usr/bin/env python3
"""Extract the per-window merged TPE vector set from a BOFuzz learn experiment.

One row per window:
- pre-trigger windows (incl. the trigger window): the observation trial
  (frontier-mean feature vector);
- post-trigger windows: the applied-vector trial only (the same-window
  observation is filtered out).

Time/window id is reconstructed from the dump sequence (one full-history
[tpe-trials] dump per window boundary). Each row carries the window's
Δedges reward. Vectors are written at 2 decimals.

Output: eval/data/bofuzz_learn_window_vectors.csv
  columns: target, window_id, <16 schema features>, reward_delta_edges

Usage:
  python3 eval/src/extract_learn_window_vectors.py \
      [--experiment bofuzz-learn-24h-v2] [--fuzzbench-root /home/zym/fuzzbench]
"""

import argparse
import csv
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_CSV = ROOT / "data" / "bofuzz_learn_window_vectors.csv"

HEADER_RE = re.compile(
    r"^\[tpe-trials\] count=(\d+) mode=learn phase=(\w+) window=(\d+) "
    r"triggered=(true|false) trigger_iteration=(\d+) ptr=(\d+)")
TRIAL_RE = re.compile(
    r"^\[tpe-trial #\d+\] iteration=(\d+) reward=ΔEdges=([-+\d.eE]+) "
    r"simplex=\[([^\]]*)\] len=(\d+)")

FEATURE_NAMES = [
    "bb_instruction_count", "numeric_immediate_count", "string_literal_ref_count",
    "const_data_ref_count", "cmp_inst_count", "arith_bitwise_count", "mem_inst_count",
    "call_count", "cfg_in_degree", "cfg_out_degree", "static_descendant_count",
    "static_ancestor_count", "entry_depth", "loop_nesting_depth", "loop_boundary_flag",
    "centrality",
]


def parse_windows(log_path):
    points = []
    seen = set()
    header = None
    new_in_block = []
    trigger_window = None
    post_counter = 0

    def flush():
        nonlocal trigger_window, post_counter
        if header is None:
            return
        phase = header.group(2)
        triggered = header.group(4) == "true"
        win_field = int(header.group(3))
        if not triggered:
            window, kind = win_field, "obs"
        elif phase == "Learn":
            window, kind = win_field, "obs"
            trigger_window = window
        else:
            post_counter += 1
            window = (trigger_window or win_field) + post_counter
            kind = "applied"
        new = sorted(new_in_block, key=lambda t: t[0])
        if kind == "obs":
            for it, vec, reward in new:
                points.append((window, vec, reward))
        elif new:
            # post-trigger: keep the applied trial (last/newest); the paired
            # observation (if present) is filtered out.
            it, vec, reward = new[-1]
            points.append((window, vec, reward))

    with open(log_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = HEADER_RE.match(line)
            if m:
                flush()
                header = m
                new_in_block = []
                continue
            m = TRIAL_RE.match(line)
            if m and header is not None:
                it = int(m.group(1))
                if it not in seen:
                    seen.add(it)
                    new_in_block.append(
                        (it, [float(x) for x in m.group(3).split(",")], float(m.group(2))))
    flush()
    return points


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--experiment", default="bofuzz-learn-24h-v2")
    parser.add_argument("--fuzzbench-root", default="/home/zym/fuzzbench")
    parser.add_argument("--out", default=str(OUT_CSV))
    args = parser.parse_args()

    folds = Path(args.fuzzbench_root) / "experiment-data" / args.experiment / "experiment-folders"
    rows = []
    for trial_dir in sorted(folds.glob("*-bofuzz_learn/trial-*")):
        log = trial_dir / "results" / "fuzzer-log.txt"
        if not log.is_file():
            print(f"[skip] no log: {trial_dir}")
            continue
        benchmark = trial_dir.parent.name.removesuffix("-bofuzz_learn")
        points = parse_windows(log)
        for window, vec, reward in sorted(points, key=lambda p: p[0]):
            if len(vec) != len(FEATURE_NAMES):
                print(f"[warn] {benchmark} window {window}: dim {len(vec)}")
            rows.append([benchmark, window] + [f"{v:.2f}" for v in vec] + [int(reward)])
        print(f"{benchmark}: {len(points)} windows")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target", "window_id"] + FEATURE_NAMES + ["reward_delta_edges"])
        w.writerows(rows)
    print(f"merged set: {len(rows)} rows -> {out}")


if __name__ == "__main__":
    main()
