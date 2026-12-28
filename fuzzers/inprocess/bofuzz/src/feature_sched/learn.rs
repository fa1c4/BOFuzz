//! Learn-mode observation and stagnation logic.
//!
//! `--mode learn` records, per window, the set of nodes that were in the
//! uncovered frontier (`f_next`) at the window start and flipped to covered
//! during the window. The per-dimension arithmetic mean of their static
//! feature vectors (normalized to a simplex) is recorded as an observation
//! trial together with the window's Δedges reward. When coverage growth
//! stagnates relative to the trailing hour, TPE starts predicting vectors
//! that participate in energy adjustment; observation recording continues.

use std::collections::HashMap;

use super::features_map::normalize_simplex_eps;

pub const HOUR_MS: u64 = 3_600_000;

/// Nodes that were in the window-start `f_next` snapshot and flipped to
/// covered during the window.
pub fn observation_nodes(f_next_snapshot: &[bool], flips: &[usize]) -> Vec<usize> {
    flips
        .iter()
        .copied()
        .filter(|&idx| f_next_snapshot.get(idx).copied().unwrap_or(false))
        .collect()
}

/// Per-dimension arithmetic mean of the static features of `nodes`,
/// normalized to a simplex. Returns `None` when `nodes` is empty. An
/// all-zero mean normalizes to the uniform simplex (EPS floor).
pub fn mean_feature_simplex(
    matrix: &HashMap<String, Vec<f64>>,
    feature_names: &[String],
    nodes: &[usize],
) -> Option<Vec<f64>> {
    if nodes.is_empty() || feature_names.is_empty() {
        return None;
    }
    let n = nodes.len() as f64;
    let mean: Vec<f64> = feature_names
        .iter()
        .map(|name| {
            let Some(arr) = matrix.get(name) else {
                return 0.0;
            };
            nodes
                .iter()
                .map(|&node| arr.get(node).copied().unwrap_or(0.0))
                .filter(|v| v.is_finite())
                .sum::<f64>()
                / n
        })
        .collect();
    normalize_simplex_eps(&mean).ok()
}

/// Drop completed-window deltas that fell out of the trailing hour.
pub fn prune_hour_buffer(buffer: &mut Vec<(u64, u64)>, now_ms: u64) {
    let cutoff = now_ms.saturating_sub(HOUR_MS);
    buffer.retain(|&(end_ms, _)| end_ms > cutoff);
}

/// Sum of Δedges over completed windows inside the trailing hour. The
/// current (just-closed) window must not be in the buffer when this is
/// called for the stagnation check.
pub fn hour_delta_sum(buffer: &[(u64, u64)], now_ms: u64) -> u64 {
    let cutoff = now_ms.saturating_sub(HOUR_MS);
    buffer
        .iter()
        .filter(|&&(end_ms, _)| end_ms > cutoff)
        .map(|&(_, delta)| delta)
        .sum()
}

/// Stagnation predicate, evaluated at each learn-window boundary.
///
/// Gate: at least one hour of run time must have elapsed. Then trigger when
/// - the window delta is below `threshold × hour_sum × window/3600`
///   (the trailing-hour growth rate prorated to one window), or
/// - the window delta is zero and either the hour sum is zero (complete
///   stagnation) or the threshold is zero (zero-threshold semantics).
pub fn stagnation_triggered(
    elapsed_ms: u64,
    hour_sum: u64,
    win_delta: u64,
    threshold: f64,
    window_secs: u64,
) -> bool {
    if elapsed_ms < HOUR_MS {
        return false;
    }
    let win = win_delta as f64;
    if win == 0.0 && (hour_sum == 0 || threshold == 0.0) {
        return true;
    }
    if hour_sum == 0 {
        return false;
    }
    let rate_limit = threshold * hour_sum as f64 * (window_secs as f64 / 3600.0);
    win < rate_limit
}

/// Whether inverse re-TPE is due: no new edges for at least `threshold_ms`.
/// The reference timestamp must be the last time new edges were observed
/// (initialized at lock time), NOT the per-window clock which resets every
/// period and would otherwise mask the elapsed idle time.
pub fn re_tpe_due(last_new_ms: u64, now_ms: u64, threshold_ms: u64) -> bool {
    now_ms.saturating_sub(last_new_ms) >= threshold_ms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matrix() -> HashMap<String, Vec<f64>> {
        let mut m = HashMap::new();
        m.insert("a".to_string(), vec![2.0, 4.0, 6.0, 0.0]);
        m.insert("b".to_string(), vec![1.0, 1.0, 1.0, 0.0]);
        m
    }

    #[test]
    fn observation_nodes_intersect_snapshot_and_flips() {
        let snapshot = vec![false, true, true, false];
        assert_eq!(observation_nodes(&snapshot, &[0, 1, 2, 3]), vec![1, 2]);
        assert_eq!(observation_nodes(&snapshot, &[0, 3]), Vec::<usize>::new());
        assert_eq!(observation_nodes(&[], &[1]), Vec::<usize>::new());
    }

    #[test]
    fn mean_feature_simplex_averages_then_normalizes() {
        let names = vec!["a".to_string(), "b".to_string()];
        let v = mean_feature_simplex(&matrix(), &names, &[0, 1]).unwrap();
        // mean a = 3, mean b = 1 -> simplex [0.75, 0.25] (EPS negligible)
        assert_eq!(v.len(), 2);
        assert!((v[0] - 0.75).abs() < 1e-5);
        assert!((v[1] - 0.25).abs() < 1e-5);
        assert!((v.iter().sum::<f64>() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn mean_feature_simplex_empty_nodes_is_none() {
        let names = vec!["a".to_string()];
        assert!(mean_feature_simplex(&matrix(), &names, &[]).is_none());
    }

    #[test]
    fn mean_feature_simplex_all_zero_mean_is_uniform() {
        let names = vec!["a".to_string(), "b".to_string()];
        let v = mean_feature_simplex(&matrix(), &names, &[3]).unwrap();
        assert!((v[0] - 0.5).abs() < 1e-5);
        assert!((v[1] - 0.5).abs() < 1e-5);
    }

    #[test]
    fn hour_buffer_prunes_and_sums_trailing_hour() {
        let now = 10 * HOUR_MS;
        let mut buf = vec![
            (now - HOUR_MS - 1, 100), // expired
            (now - HOUR_MS + 1, 10),
            (now - 600_000, 20),
        ];
        prune_hour_buffer(&mut buf, now);
        assert_eq!(buf.len(), 2);
        assert_eq!(hour_delta_sum(&buf, now), 30);
    }

    #[test]
    fn re_tpe_timing_uses_idle_reference_not_window_clock() {
        let hour = 3_600_000u64;
        // last new edges at t=10h; window clock keeps resetting to now.
        let last_new = 10 * hour;
        assert!(!re_tpe_due(last_new, 10 * hour + hour - 1, hour));
        assert!(re_tpe_due(last_new, 10 * hour + hour, hour));
        assert!(re_tpe_due(last_new, 32 * hour, hour)); // 22h idle -> due
        // a fresh window-clock reset must NOT refresh the idle reference
        let window_clock_reset = 32 * hour;
        assert!(re_tpe_due(last_new, window_clock_reset, hour));
    }

    #[test]
    fn stagnation_requires_one_hour_gate() {
        assert!(!stagnation_triggered(HOUR_MS - 1, 1000, 0, 0.2, 600));
        assert!(stagnation_triggered(HOUR_MS, 0, 0, 0.2, 600));
    }

    #[test]
    fn stagnation_uses_prorated_hourly_rate() {
        // hour_sum = 600, window = 600s -> per-window rate 100, limit 20.
        assert!(stagnation_triggered(HOUR_MS, 600, 19, 0.2, 600));
        assert!(!stagnation_triggered(HOUR_MS, 600, 20, 0.2, 600));
        assert!(!stagnation_triggered(HOUR_MS, 600, 50, 0.2, 600));
    }

    #[test]
    fn stagnation_zero_rules() {
        // hour sum zero: only zero window delta triggers.
        assert!(stagnation_triggered(HOUR_MS, 0, 0, 0.2, 600));
        assert!(!stagnation_triggered(HOUR_MS, 0, 1, 0.2, 600));
        // threshold zero: triggers exactly when window delta is zero.
        assert!(stagnation_triggered(HOUR_MS, 600, 0, 0.0, 600));
        assert!(!stagnation_triggered(HOUR_MS, 600, 1, 0.0, 600));
    }
}
