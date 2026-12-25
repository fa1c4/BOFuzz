use libafl::corpus::CorpusId;
use libafl_bolts::SerdeAny;
use serde::{Deserialize, Serialize};

pub type BitSet = Vec<bool>;

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct PathWeightMeta {
    pub w: f64,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct GlobalStatsMeta {
    pub stats: super::stats::WeightStats,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct FeaturesMapMeta {
    pub feats: Vec<f64>,
}

#[derive(Debug, Serialize, Deserialize, SerdeAny, Clone)]
pub struct SancovIndexesMetadata {
    pub list: Vec<usize>,
}
impl SancovIndexesMetadata {
    pub fn new(list: Vec<usize>) -> Self {
        Self { list }
    }
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct FeaturesMatrixMeta {
    pub matrix: std::collections::HashMap<String, Vec<f64>>,
    pub sites: usize,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct SancovFacfgMeta {
    pub iteration: u64,
    pub n_sancov_sites: usize,
    pub successors: Vec<Vec<usize>>,
    pub predecessors: Vec<Vec<usize>>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightComputeMode {
    Frontier,
    Path,
}

#[allow(clippy::derivable_impls)]
impl Default for WeightComputeMode {
    fn default() -> Self {
        Self::Frontier
    }
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct WeightComputeModeMeta {
    pub mode: WeightComputeMode,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct TestcaseFeatureWeightMeta {
    pub iteration: u64,
    pub weight: f64,
    pub mode: WeightComputeMode,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct FrontierMeta {
    pub iteration: u64,
    pub covered: BitSet,
    pub f_prev: BitSet,
    pub f_next: BitSet,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct CoverageProgressMeta {
    pub last_covered_edges: u64,
}

/// Bookkeeping for periodic frontier snapshots. Lives in state metadata so the
/// snapshot cadence and coverage-delta baseline survive crash/restart cycles.
#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct FrontierSnapshotMeta {
    pub initialized: bool,
    pub last_snapshot_ms: u64,
    pub last_covered_sites: u64,
    pub last_edges: u64,
    pub next_index: u64,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct CoverageDeltaMeta {
    pub iteration: u64,
    pub delta_edges: u64,
    pub newly_covered_sancov: Vec<usize>,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct ExploreCreditMeta {
    pub iteration: u64,
    pub credits: Vec<f64>,
    pub total_delta_edges: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ExploreCreditEntry {
    pub iteration: u64,
    pub corpus_id: Option<CorpusId>,
    pub delta_edges: u64,
    pub frontier_nodes: Vec<usize>,
    pub credit_delta: Vec<f64>,
    pub cumulative_credits: Vec<f64>,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct ExploreCreditHistoryMeta {
    pub entries: Vec<ExploreCreditEntry>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VecMaskMode {
    Full,
    Explicit,
    AutoCredit,
}

#[allow(clippy::derivable_impls)]
impl Default for VecMaskMode {
    fn default() -> Self {
        Self::Full
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum TpeInitSource {
    ExternalCandidateFile,
    ExploreCreditsExactFirst,
    EqualSimplexFallback,
    LearnMode,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct VecMaskRuntimeMeta {
    pub mode: VecMaskMode,
    pub credit_top_k: usize,
    pub requested_explicit_mask: Option<Vec<bool>>,
    pub mask_committed: bool,
    pub tpe_init_committed: bool,
    pub effective_mask: Vec<bool>,
    pub selected_feature_names: Vec<String>,
    pub selected_schema_indices: Vec<usize>,
    pub candidate_file_path: Option<String>,
    pub candidate_file_loaded: bool,
    pub tpe_init_source: Option<TpeInitSource>,
    pub explore_credits_full: Vec<f64>,
    pub explore_credits_active: Vec<f64>,
    pub normalized_credit_init_v: Vec<f64>,
    pub positive_credit_count: usize,
    pub positive_credit_sum: f64,
    pub fallback_reason: Option<String>,
}

impl Default for VecMaskRuntimeMeta {
    fn default() -> Self {
        Self {
            mode: VecMaskMode::Full,
            credit_top_k: 8,
            requested_explicit_mask: None,
            mask_committed: false,
            tpe_init_committed: false,
            effective_mask: Vec::new(),
            selected_feature_names: Vec::new(),
            selected_schema_indices: Vec::new(),
            candidate_file_path: None,
            candidate_file_loaded: false,
            tpe_init_source: None,
            explore_credits_full: Vec::new(),
            explore_credits_active: Vec::new(),
            normalized_credit_init_v: Vec::new(),
            positive_credit_count: 0,
            positive_credit_sum: 0.0,
            fallback_reason: None,
        }
    }
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct FeatureVectorMeta {
    pub iteration: u64,
    pub simplex_weights: Vec<f64>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpePhase {
    Explore,
    PendingRecompute,
    ActiveWindow,
    LockedBest,
    /// Learn mode: observation-only windows before the stagnation trigger.
    Learn,
}

#[allow(clippy::derivable_impls)]
impl Default for TpePhase {
    fn default() -> Self {
        Self::Explore
    }
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct TpeIterationMeta {
    pub current_iteration: u64,
    pub active_iteration: Option<u64>,
    pub pending_iteration: Option<u64>,
    pub phase: TpePhase,
    pub active_start_ms: Option<u64>,
    pub active_start_edges: Option<u64>,
    pub last_new_edges_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct RuntimeCreditMeta {
    pub iteration: u64,
    pub credits: Vec<f64>,
    pub total_delta_edges: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RuntimeCreditEntry {
    pub iteration: u64,
    pub phase: TpePhase,
    pub corpus_id: Option<CorpusId>,
    pub delta_edges: u64,
    pub frontier_nodes: Vec<usize>,
    pub credit_delta: Vec<f64>,
    pub cumulative_credits: Vec<f64>,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct RuntimeCreditHistoryMeta {
    pub entries: Vec<RuntimeCreditEntry>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct FeatureSchemaFile {
    pub schema_version: u64,
    pub features: Vec<FeatureSpec>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct FeatureSpec {
    pub id: String,
    pub name: String,
    pub group: Option<String>,
    pub aliases: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct FeatureGlobalsMeta {
    pub features_active: bool,
    pub feat_exists: bool,
    pub tpe_satisfied: bool,

    pub feat_val0: f64,
    pub explore_time_secs: u64,
    pub tpe_period_secs: u64,
    pub alpha_init: f64,

    pub factor_params: super::factor::FactorParams,
    pub current_v: Vec<f64>,
    pub v_candidates: Vec<Vec<f64>>,
    pub fuzz_start_epoch_ms: u64,

    pub schema_version: u64,
    pub schema_features: Vec<FeatureSpec>,
    pub vec_mask: Vec<bool>,
    pub active_features: Vec<FeatureSpec>,
    pub active_feature_names: Vec<String>,
    pub feature_dim: usize,
}

impl Default for FeatureGlobalsMeta {
    fn default() -> Self {
        Self {
            features_active: false,
            feat_exists: false,
            tpe_satisfied: false,
            feat_val0: 0.0,
            explore_time_secs: 43200,
            tpe_period_secs: 600,
            alpha_init: 0.85,
            factor_params: super::factor::FactorParams::default(),
            current_v: Vec::new(),
            v_candidates: Vec::new(),
            fuzz_start_epoch_ms: 0,
            schema_version: 4,
            schema_features: Vec::new(),
            vec_mask: Vec::new(),
            active_features: Vec::new(),
            active_feature_names: Vec::new(),
            feature_dim: 0,
        }
    }
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct TpeHistoryMeta {
    pub trials: Vec<(Vec<f64>, f64, u64)>,
    pub last_vec: Vec<f64>,
    pub last_check_ms: Option<u64>,
    pub last_corpus: Option<usize>,
    pub last_cov: Option<usize>,
    pub max_trials: usize,
    /// Learn-mode sliding-window start index: only trials at or after this
    /// index participate in TPE prediction. Old entries are kept, not deleted.
    #[serde(default)]
    pub history_start: usize,
    /// Persisted per-trial iteration numbers (parallel to `trials`) so learn
    /// numbering survives restarts and MAX_TRIALS drains. Empty for legacy runs.
    #[serde(default)]
    pub iterations: Vec<u64>,
}

/// Runtime state of `--mode learn`. Present only in learn runs; its presence
/// is also the persisted mode marker used to reject cross-mode resumes.
#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct LearnModeMeta {
    /// Stagnation threshold ratio in [0, 1].
    pub threshold: f64,
    /// TPE history sliding window length, in hours (> 0).
    pub sliding_hours: f64,
    /// One-way gate: TPE participates in energy adjustment once triggered.
    pub triggered: bool,
    pub trigger_ms: u64,
    /// Iteration of the observation trial recorded at the trigger boundary.
    pub trigger_iteration: u64,
    /// Learn-phase window clock (0 = not yet initialized).
    pub window_start_ms: u64,
    pub window_start_edges: u64,
    /// Number of completed learn-phase windows.
    pub window_index: u64,
    /// f_next snapshot taken at the current window start.
    pub f_next_snapshot: BitSet,
    /// uncovered->covered flips accumulated during the current window.
    pub window_newly_covered: Vec<usize>,
    /// (window_end_ms, delta_edges) of completed windows, trailing hour only.
    pub hour_buffer: Vec<(u64, u64)>,
    /// Next trial iteration to assign (monotonic across learn and active phases).
    pub next_iteration: u64,
}

impl Default for LearnModeMeta {
    fn default() -> Self {
        Self {
            threshold: 0.2,
            sliding_hours: 4.0,
            triggered: false,
            trigger_ms: 0,
            trigger_iteration: 0,
            window_start_ms: 0,
            window_start_edges: 0,
            window_index: 0,
            f_next_snapshot: Vec::new(),
            window_newly_covered: Vec::new(),
            hour_buffer: Vec::new(),
            next_iteration: 1,
        }
    }
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug)]
pub struct FactorParamsMeta {
    pub params: super::factor::FactorParams,
}

#[derive(Serialize, Deserialize, SerdeAny, Clone, Debug, Default)]
pub struct RuntimeDataExportMeta {
    pub output_path: String,
    pub last_export_ms: u64,
}
