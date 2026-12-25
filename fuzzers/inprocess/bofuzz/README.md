# BOFuzz Inprocess Fuzzer

A singlethreaded libfuzzer-like fuzzer with static-feature weight scheduling, built on LibAFL.

## Required Schema File

BOFuzz requires a feature schema at:
```
BOFuzz/static_analysis/features_schema.json
```

The schema defines 16 canonical features (I00–I07 instruction-level, S00–S07 structural-level)
with `schema_version: 4`. The runtime requires all 16 in canonical order.

## Build

```shell
cd fuzzers/inprocess/bofuzz
cargo build --profile release-bofuzz --features no_link_main

# Build the stub runtime (provides main() and cmplog stubs for linking)
clang -c stub_rt.c -o stub_rt.o
ar r stub_rt.a stub_rt.o
```

## Feature Map Format

The feature map must be a JSON dict keyed by canonical feature names:
```json
{
  "bb_instruction_count": [...],
  "numeric_immediate_count": [...],
  ...
  "centrality": [...]
}
```

Each feature array must have length equal to `sancov_sites`. Legacy 8-key maps
(`imme`, `strc`, `mem`, `arith`, `indeg`, `offsp`, `btw`, `depth`) are **not** accepted.

## `--vec-mask`

Controls the feature coordinate space, aligned to `features_schema.json` order.

Accepted fixed-mask formats:
```bash
--vec-mask='[1,1,1,1,1,1,1,1,0,0,0,0,0,0,0,0]'
--vec-mask='1,1,1,1,1,1,1,1,0,0,0,0,0,0,0,0'
--vec-mask='1111111100000000'
```

If absent, BOFuzz uses all 16 features (`1111111111111111`). An explicit mask is immutable for the full run: Explore credits, runtime credits, and TPE vectors use only enabled dimensions, with inactive schema dimensions omitted. All-zero masks are fatal.

Adaptive mode is enabled with:
```bash
--vec-mask auto-credit --credit-top-k 8
```

Auto-credit explores with all schema features, then selects up to `--credit-top-k` strictly positive frontier-credit features at the Explore/TPE boundary. If fewer than `k` features have positive credit, only those features remain active. If no feature has positive credit, BOFuzz falls back to full-schema TPE initialized from an equal-simplex vector.

## TPE Vector Format

Every runtime TPE vector is `[active_weight_0, ..., active_weight_{active_dim-1}]`.
There are no alpha entries and no placeholder entries for disabled dimensions.
Credit-based initialization enqueues the exact normalized Explore-credit vector first, followed by random neighboring samples.

## Candidate File Format

`{target}_v_candidates.json` must contain weights-only vectors of length `active_dim`:
```json
[
  [0.0625, 0.0625, 0.0625, 0.0625, 0.0625, 0.0625, 0.0625, 0.0625,
   0.0625, 0.0625, 0.0625, 0.0625, 0.0625, 0.0625, 0.0625, 0.0625]
]
```

For full-schema and explicit-mask modes, a valid candidate file keeps priority over Explore-credit initialization; the credit vector is still recorded in `runtime_data.json`. For auto-credit mode, candidate files are always ignored and are not parsed or validated.

If an explicit `--vec-mask` changes, candidate files must be regenerated.
Old seven-coordinate candidates are rejected in full mode. Use a fresh output directory
when moving a seven-feature run to the 16-feature default.

The default `--weight-compute frontier` mode also requires
`{target}_sancov_facfg.json` alongside the target binary. This FACFG
(feature-annotated control-flow graph) projection is paired with the feature
map by sancov site index. Its JSON contract is `kind: bofuzz-sancov-facfg`
with `schema_version: 4`. A missing feature map
is fatal unless `--feat-mode 0` explicitly requests cold fuzzing.

## Runtime Data

BOFuzz writes `<output_root>/runtime_data.json` atomically. The file records mask policy, selected features, initialization source, Explore credits, post-Explore runtime credits, and TPE history with separate coordinate feature names for each vector space.

## Run Modes (`--mode`)

| Mode | Behavior |
|---|---|
| `cold` (default) | Existing BOFuzz behavior, including the cold-start (Explore) phase controlled by `--explore-time-secs`. |
| `learn` | Observation-only TPE learning from t=0 (no cold-start). Energy adjustment is enabled by a coverage-stagnation trigger and stays on for the rest of the run. |

Learn-mode options (ignored with a warning in `cold` mode):

| Option | Default | Description |
|---|---|---|
| `--threshold` | `0.2` | Stagnation ratio in [0,1]. At each window boundary (after ≥1h of run time), trigger when `window Δedges < threshold × trailing-hour Δedges × window/3600`. Zero window delta also triggers when the hour sum is zero or the threshold is zero. |
| `--sliding` | `4` | TPE history sliding window in hours (>0). Only trials whose window ended within this window participate in TPE prediction; older trials are kept but excluded via a start-index pointer. |

Learn-mode semantics:

- Windows reuse `--tpe-period-secs` (default 600s). Each window records an
  observation trial: the per-dimension arithmetic mean of the static features
  of the nodes that were in the uncovered frontier `f_next` at the window start
  and became covered during the window, normalized to a simplex, paired with
  the window's Δedges reward. If that set is empty, the mean over the
  window-end covered frontier `f_prev` is used; if `f_prev` is empty too, no
  trial is recorded for the window.
- Before the trigger, TPE only learns: no weight recompute is published and
  the energy factor stays 1 (plain LibAFL scheduling).
- At the trigger boundary the next vector is predicted by KDE TPE over the
  sliding-window history (fallback: best-reward trial vector, then uniform
  `1/n`), published, and energy adjustment begins. The trigger is one-way.
- After the trigger, every window records two trials with the same reward:
  first the observation (frontier-mean) trial, then the applied-vector trial.
  Trial iterations are monotonic across the whole run. LockedBest/re-TPE
  behave as in cold mode, and observation recording never stops.
- Learn mode requires the feature map and the sancov FACFG regardless of
  `--weight-compute`, forbids `--feat-mode 0` and `--vec-mask auto-credit`,
  and ignores external candidate files. The run mode is locked per output
  directory: resuming with a different `--mode` is rejected.
- Logs: every window boundary dumps the full TPE history via `[tpe-trials]`
  (trial line format unchanged); `[BOFuzz tpe-info]` lines carry
  `mode=learn` context (phase, window, trigger, pointer, hourly rate).
  `runtime_data.json` gains a `learn` section.

## CLI Options

| Option | Default | Description |
|---|---|---|
| `--features-schema` | `BOFuzz/static_analysis/features_schema.json` | Path to schema |
| `--features-map` | `{exe}_features_map.json` | Path to feature map |
| `--sancov-facfg` | `{exe}_sancov_facfg.json` | Sancov FACFG required by default frontier weights |
| `--vec-mask` | all enabled | Feature mask or `auto-credit` |
| `--feat-mode` | `1` | 0=off, 1=weight, 2=power, 3=both |
| `--explore-time-secs` | `43200` | Explore time in seconds |
| `--tpe-period-secs` | `600` | TPE period in seconds |
| `--alpha` | `0.2` | Alpha parameter |
| `--beta` | `0.6` | Beta parameter |
| `--credit-top-k` | `8` | Maximum positive-credit features selected by `--vec-mask auto-credit` |

## Example

All features enabled:
```bash
./target_fuzzer \
  --features-schema /path/to/BOFuzz/static_analysis/features_schema.json \
  --features-map ./target_features_map.json \
  --feat-mode 1 \
  -i seeds -o findings
```

Instruction-only:
```bash
./target_fuzzer \
  --features-schema /path/to/BOFuzz/static_analysis/features_schema.json \
  --features-map ./target_features_map.json \
  --feat-mode 1 \
  --vec-mask='1111111100000000' \
  -i seeds -o findings
```

Auto-credit:
```bash
./target_fuzzer \
  --features-schema /path/to/BOFuzz/static_analysis/features_schema.json \
  --features-map ./target_features_map.json \
  --feat-mode 1 \
  --vec-mask auto-credit \
  --credit-top-k 8 \
  -i seeds -o findings
```
