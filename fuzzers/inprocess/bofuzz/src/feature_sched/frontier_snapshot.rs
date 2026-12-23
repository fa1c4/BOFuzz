//! Periodic frontier snapshots for intermediate-state experiments.
//!
//! Every `interval_secs`, dump the current sancov-site frontier (the covered row
//! `f_prev` and the uncovered row `f_next`) together with each node's full static
//! feature vector, plus the coverage increment accumulated since the previous
//! snapshot. Snapshots are written as self-describing JSON files under
//! `<output_root>/frontier_snapshots/`.
//!
//! The feature matrix is held in memory on the stage (not in state metadata) so
//! it does not bloat the restart shmem; it is reloaded on every process restart.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::Write,
    path::PathBuf,
};

use libafl::{
    common::{HasMetadata, HasNamedMetadata},
    events::EventFirer,
    executors::{Executor, HasObservers},
    feedbacks::MapFeedbackMetadata,
    inputs::BytesInput,
    stages::Stage,
    Error,
};
use libafl_bolts::current_time;
use serde::Serialize;

use super::metadata::{FrontierMeta, FrontierSnapshotMeta, TpeIterationMeta, TpePhase};
use super::{get_fuzz_start, get_schema_version};

/// Static configuration for frontier snapshotting. The full canonical feature
/// matrix is kept here (in memory) so snapshots always record every schema
/// feature regardless of the active scheduling mask.
#[derive(Clone)]
pub struct FrontierSnapshotConfig {
    pub interval_secs: u64,
    pub output_dir: PathBuf,
    pub edges_name: String,
    pub feature_names: Vec<String>,
    pub full_matrix: HashMap<String, Vec<f64>>,
    pub n_sites: usize,
}

#[derive(Serialize)]
struct SnapshotFile {
    kind: &'static str,
    schema_version: u64,
    index: u64,
    elapsed_secs: u64,
    timestamp_ms: u64,
    tpe_iteration: u64,
    phase: TpePhase,
    n_sancov_sites: usize,
    covered_sites: u64,
    covered_edges: u64,
    delta_covered_sites: u64,
    delta_covered_edges: u64,
    f_prev_count: usize,
    f_next_count: usize,
    feature_names: Vec<String>,
    // Each entry is [sancov_site_index, [feature_0, ..., feature_{d-1}]].
    f_prev: Vec<(usize, Vec<f64>)>,
    f_next: Vec<(usize, Vec<f64>)>,
}

fn site_vector(cfg: &FrontierSnapshotConfig, site: usize) -> Vec<f64> {
    cfg.feature_names
        .iter()
        .map(|name| {
            cfg.full_matrix
                .get(name)
                .and_then(|arr| arr.get(site))
                .copied()
                .unwrap_or(0.0)
        })
        .collect()
}

fn collect_row(cfg: &FrontierSnapshotConfig, bits: &[bool]) -> Vec<(usize, Vec<f64>)> {
    bits.iter()
        .enumerate()
        .filter_map(|(site, &set)| {
            if set {
                Some((site, site_vector(cfg, site)))
            } else {
                None
            }
        })
        .collect()
}

fn current_edges<S: HasNamedMetadata>(state: &S, edges_name: &str) -> u64 {
    state
        .named_metadata_map()
        .get::<MapFeedbackMetadata<u8>>(edges_name)
        .map(|m| m.num_covered_map_indexes as u64)
        .unwrap_or(0)
}

fn write_atomic(path: &PathBuf, data: &SnapshotFile) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut file = File::create(&tmp_path)?;
        serde_json::to_writer(&mut file, data).map_err(|e| Error::serialize(e.to_string()))?;
        file.write_all(b"\n")?;
        file.flush()?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Emit one frontier snapshot if due (or when `force`). Returns `true` when a
/// snapshot was written. The first call emits a baseline snapshot (index 0) with
/// zero deltas; subsequent calls report the coverage increment over the window.
pub fn export_snapshot<S: HasMetadata + HasNamedMetadata>(
    state: &mut S,
    cfg: &FrontierSnapshotConfig,
    force: bool,
) -> Result<bool, Error> {
    if cfg.interval_secs == 0 && !force {
        return Ok(false);
    }

    let now_ms = current_time().as_millis() as u64;
    let mut meta = state
        .metadata_map()
        .get::<FrontierSnapshotMeta>()
        .cloned()
        .unwrap_or_default();

    let interval_ms = cfg.interval_secs.saturating_mul(1000);
    if meta.initialized && !force && now_ms.saturating_sub(meta.last_snapshot_ms) < interval_ms {
        return Ok(false);
    }

    // Frontier may not exist yet (no coverage observed); fall back to empty rows.
    let frontier = state
        .metadata_map()
        .get::<FrontierMeta>()
        .cloned()
        .unwrap_or_else(|| FrontierMeta {
            iteration: 0,
            covered: vec![false; cfg.n_sites],
            f_prev: vec![false; cfg.n_sites],
            f_next: vec![false; cfg.n_sites],
        });

    let covered_sites = frontier.covered.iter().filter(|&&b| b).count() as u64;
    let edges = current_edges(state, &cfg.edges_name);

    let is_baseline = !meta.initialized;
    let (delta_sites, delta_edges) = if is_baseline {
        (0, 0)
    } else {
        (
            covered_sites.saturating_sub(meta.last_covered_sites),
            edges.saturating_sub(meta.last_edges),
        )
    };

    let tpe_iter = state
        .metadata_map()
        .get::<TpeIterationMeta>()
        .cloned()
        .unwrap_or_default();
    let start_ms = get_fuzz_start(state);
    let elapsed_secs = now_ms.saturating_sub(start_ms) / 1000;

    let f_prev = collect_row(cfg, &frontier.f_prev);
    let f_next = collect_row(cfg, &frontier.f_next);

    let snapshot = SnapshotFile {
        kind: "bofuzz-frontier-snapshot",
        schema_version: get_schema_version(state),
        index: meta.next_index,
        elapsed_secs,
        timestamp_ms: now_ms,
        tpe_iteration: tpe_iter.current_iteration,
        phase: tpe_iter.phase,
        n_sancov_sites: cfg.n_sites,
        covered_sites,
        covered_edges: edges,
        delta_covered_sites: delta_sites,
        delta_covered_edges: delta_edges,
        f_prev_count: f_prev.len(),
        f_next_count: f_next.len(),
        feature_names: cfg.feature_names.clone(),
        f_prev,
        f_next,
    };

    let path = cfg
        .output_dir
        .join(format!("snapshot_{:05}.json", meta.next_index));
    write_atomic(&path, &snapshot)?;

    meta.initialized = true;
    meta.last_snapshot_ms = now_ms;
    meta.last_covered_sites = covered_sites;
    meta.last_edges = edges;
    meta.next_index = meta.next_index.saturating_add(1);
    state.add_metadata(meta);

    Ok(true)
}

/// Stage wrapper that triggers a snapshot check on every fuzzing iteration.
pub struct FrontierSnapshotStage {
    pub cfg: FrontierSnapshotConfig,
}

impl FrontierSnapshotStage {
    pub fn new(cfg: FrontierSnapshotConfig) -> Self {
        Self { cfg }
    }
}

impl<E, EM, S, Z> Stage<E, EM, S, Z> for FrontierSnapshotStage
where
    E: Executor<EM, BytesInput, S, Z> + HasObservers,
    EM: EventFirer<BytesInput, S>,
    S: HasMetadata + HasNamedMetadata,
{
    fn perform(
        &mut self,
        _fuzzer: &mut Z,
        _executor: &mut E,
        state: &mut S,
        _mgr: &mut EM,
    ) -> Result<(), Error> {
        export_snapshot(state, &self.cfg, false)?;
        Ok(())
    }

    fn should_restart(&mut self, _state: &mut S) -> Result<bool, Error> {
        // `perform` runs only when this returns true; the snapshot cadence is
        // enforced inside `export_snapshot`.
        Ok(true)
    }

    fn clear_progress(&mut self, _state: &mut S) -> Result<(), Error> {
        Ok(())
    }
}