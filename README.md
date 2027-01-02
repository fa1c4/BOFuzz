# BOFuzz

BOFuzz is a coverage-guided fuzzer built on [LibAFL](https://github.com/AFLplusplus/LibAFL) 0.15.0.
It guides seed scheduling with **static basic-block features** and **online-optimized feature weights**.

## Method in a nutshell

```
instrumented binary ──IDA──▶ FA-CFG (16 features / basic block)
                                │  linear min-max normalization → [0,1]
                                ▼
              directed-successor Voronoi regions around sancov sites
                                │  region-sum aggregation
                                ▼
        sancov-aligned 16-D feature map  +  sancov FACFG projection
                                │
                                ▼
   runtime: frontier feature vectors ──TPE──▶ feature weights ──▶ seed scheduling / energy
```

- **Static features.** Each basic block of the target-only CFG is annotated with 16
  non-negative features: 8 instruction-level (instruction count, numeric immediates,
  string/const-data references, comparisons, arithmetic/bitwise, memory ops, calls)
  and 8 structural (in/out degree, descendant/ancestor counts, entry depth, loop
  nesting, loop boundary, centrality). Features are normalized per target with pure
  linear min-max into `[0, 1]`.
- **Sancov alignment.** The FA-CFG is partitioned into directed-successor Voronoi
  regions seeded at the sanitizer-coverage instrumentation sites; block features are
  summed per region, yielding one 16-D vector per sancov site (the runtime feature map).
- **Feature importance.** FACFG-RDS = Moran's I(rank(z)) × Gini(z) measures how strongly
  each feature clusters on the CFG; it drives feature-selection views and ablations.
- **Online weight optimization.** At runtime BOFuzz computes frontier feature vectors
  and uses a Tree-structured Parzen Estimator (KDE in ALR space) to propose feature
  weights every window (default 600 s), rewarded by newly covered edges (Δedges).
  Weights rank seeds (weight scheduling) and/or scale seed energy through a bounded
  multiplicative factor in `[gmin, gmax]` (power scheduling).
- **Run modes.** `cold`: an Explore phase (default 12 h) before feature guidance kicks
  in. `learn`: TPE observes from t=0; energy adjustment is enabled by a
  coverage-stagnation trigger, and only trials inside a sliding history window
  (default 4 h) feed the TPE.

## Dependencies

Verified configuration: Ubuntu 22.04 host / Ubuntu 20.04 container, Rust 1.89.0,
LLVM/Clang 17, Python 3.10–3.12, IDA Pro 9.3.

| Component | Requirement |
|---|---|
| OS | Linux x86_64 |
| Rust | **1.89.0** via rustup (edition 2021). Pinned by `fuzzers/inprocess/bofuzz/rust-toolchain.toml` — newer toolchains break LibAFL 0.15 observer matching |
| LLVM/Clang | 15+ (17 used in the reference builds); `lld` recommended |
| Python | ≥ 3.8 (extractor is pure stdlib — no numpy/scipy/pandas) |
| IDA Pro | **9.3** with IDALIB (`libidalib.so`) and a valid license (`~/.idapro`) |
| idapro shim | `pip install <ida-dir>/idalib/python` (or put `<ida-dir>/idalib/python` on `PYTHONPATH`) |
| Build tools | `git`, `make`, `binutils` (`ar`), `unzip`, `pkg-config` |
| Optional | `libjemalloc2` (runtime `LD_PRELOAD`), `clang` for `stub_rt.c` |

Setup:

```shell
# Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
rustup toolchain install 1.89.0

# LLVM/Clang (Ubuntu; or use your distro's llvm-15+ packages)
sudo apt install clang llvm lld make git binutils unzip pkg-config libjemalloc2

# IDA Pro 9.3: install to e.g. ~/ida-pro-9.3, launch it once and accept the license.
# Then install the IDALIB Python shim and register the install dir:
python3 -m pip install ~/ida-pro-9.3/idalib/python
python3 ~/ida-pro-9.3/idalib/python/py-activate-idalib.py
```

## Build the engine

The crate pins Rust 1.89.0 via `rust-toolchain.toml` (rustup downloads it
automatically); building with a newer toolchain fails at runtime with
`KeyNotFound("Observer not found")` during corpus load.

```shell
cd fuzzers/inprocess/bofuzz
cargo build --profile release-bofuzz --features no_link_main

# stub runtime (weak main/cmplog references for linking targets)
clang -c stub_rt.c -o stub_rt.o
ar r stub_rt.a stub_rt.o
```

Outputs: `target/release-bofuzz/libafl_cc`, `libafl_cxx` (instrumenting compiler
wrappers) and the BOFuzz runtime linked into your target via `--libafl`.

## Pipeline

### 1. Instrument your target

Compile with the BOFuzz wrappers and sanitizer-coverage instrumentation; link the
stub runtime:

```shell
export CC=$PWD/fuzzers/inprocess/bofuzz/target/release-bofuzz/libafl_cc
export CXX=$PWD/fuzzers/inprocess/bofuzz/target/release-bofuzz/libafl_cxx
export CFLAGS="--libafl -g -O3 -fsanitize-coverage=trace-pc-guard,trace-cmp,inline-8bit-counters,pc-table"
export CXXFLAGS="--libafl --std=c++14 -g -O3 -fsanitize-coverage=trace-pc-guard,trace-cmp,inline-8bit-counters,pc-table"
export LDFLAGS="--libafl -fsanitize-coverage=trace-pc-guard,trace-cmp,inline-8bit-counters,pc-table"
export FUZZER_LIB=$PWD/fuzzers/inprocess/bofuzz/stub_rt.a
# ... build your project / harness with these (see example/ for a complete harness build)
```

### 2. Extract static features (IDA/IDALIB)

```shell
python3 static_analysis/features_extractor.py \
    --idapro --ida-dir ~/ida-pro-9.3 \
    --input-file ./your_fuzzer
# artifacts land next to the binary; use --output-dir DIR to redirect
```

Runtime inputs produced for target `<t>`:

- `<t>_features_map.json` — 16-key map, each array aligned to sancov sites
- `<t>_sancov_facfg.json` — sancov-site successor/predecessor projection
- `features_schema.json` — canonical 16-feature schema (`schema_version: 4`)

The extractor also writes analysis artifacts (full FACFG, Voronoi regions,
FACFG-RDS statistics, feature rankings, selection-view masks). Sanity check without
IDA: `python3 static_analysis/features_extractor.py --self-test-facfg-stats`.

**The map and FACFG must match the exact instrumented binary — regenerate them
whenever you relink the target.**

### 3. Run

```shell
./your_fuzzer \
    --features-schema static_analysis/features_schema.json \
    --features-map ./your_fuzzer_features_map.json \
    --sancov-facfg ./your_fuzzer_sancov_facfg.json \
    --feat-mode 1 --weight-compute frontier \
    --mode learn --threshold 0.2 --sliding 4 --tpe-period-secs 600 \
    -i seeds/ -o corpus/
```

Cold-start variant: `--mode cold --explore-time-secs 43200` (Explore phase before
feature guidance). Key options:

| Option | Default | Meaning |
|---|---|---|
| `--feat-mode` | `1` | 0 off · 1 weight scheduling · 2 power scheduling · 3 both |
| `--mode` | `cold` | `cold` (Explore cold start) / `learn` (TPE from t=0, stagnation trigger) |
| `--weight-compute` | `frontier` | frontier-based feature weights (`path` alternative) |
| `--explore-time-secs` | `43200` | cold-mode Explore duration |
| `--tpe-period-secs` | `600` | TPE window length |
| `--threshold` / `--sliding` | `0.2` / `4` | learn-mode stagnation threshold / TPE history window (hours) |
| `--vec-mask` | all 16 | feature bitstring or `auto-credit` (`--credit-top-k`, default 8) |
| `--alpha` `--beta` `--gmin` `--gmax` | `0.85` `0.6` `0.5` `2.0` | energy-factor mapping parameters |

Missing/invalid schema or feature map is fatal; use `--feat-mode 0` for plain cold
fuzzing without features.

## Example: zlib (end-to-end)

`example/zlib_uncompress_demo.sh` runs the whole pipeline: builds the engine, clones
zlib, compiles the instrumented `zlib_uncompress_fuzzer` harness, extracts features
with IDA/IDALIB, and starts fuzzing (cold mode, 10-min Explore, 5-min TPE period).

```shell
export IDA_DIR=/path/to/ida-pro-9.3        # IDA Pro 9.3 install dir
# only if the idapro shim is NOT pip-installed:
export PYTHONPATH=$IDA_DIR/idalib/python

./example/zlib_uncompress_demo.sh
# extra args are passed to the fuzzer, e.g.:
./example/zlib_uncompress_demo.sh --mode learn --tpe-period-secs 300
```

Everything is built under `example/work/` (gitignored); the binary, feature
artifacts, corpus and findings live in `example/work/zlib/out/`. Seeds come from
`example/seed_corpus.zip`.
