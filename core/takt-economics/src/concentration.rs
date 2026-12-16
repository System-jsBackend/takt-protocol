//! Hashrate and miner-reward concentration metrics (Gini, HHI, Nakamoto coefficient).
//!
//! Strictly operates ONLY on `AddressRole::Miner` entries (excluding `Pool`, `TreasuryVault`,
//! `Exchange`, and `BridgeVault`), and explicitly warns that pseudonymous wallet addresses
//! do not map 1:1 to human identities.

use crate::accounting::TrackedAddress;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcentrationMetrics {
    pub miner_count: usize,
    pub requested_top_share_pct: f64,
    pub effective_top_share_pct: f64,
    pub top10_share_pct: f64,
    pub gini_coefficient: f64,
    /// Herfindahl-Hirschman Index on the standard `0..=10_000` scale.
    pub hhi: f64,
    /// Minimum number of top miner entities needed to exceed 50% hashrate/supply control.
    pub nakamoto_coefficient: usize,
    /// True if top-1 share >= 50% or Nakamoto coefficient <= 1.
    pub majority_capture_risk: bool,
    /// Explicit note reminding auditors that addresses != unique humans.
    pub sybil_caveat: String,
}

pub const SYBIL_CAVEAT_MSG: &str =
    "Miner addresses are pseudonymous keys, NOT verified human identities; one entity can operate multiple Miner addresses.";

/// Builds a deterministic descending vector of miner shares summing to `1.0`
/// for `miner_count` miners and a requested top-entity share in `[0.0, 1.0]`.
pub fn build_miner_shares(miner_count: usize, requested_top_share: f64) -> Vec<f64> {
    if miner_count == 0 {
        return Vec::new();
    }
    if miner_count == 1 {
        return vec![1.0];
    }

    let n_f = miner_count as f64;
    let min_possible_top = 1.0 / n_f;
    let top_share = requested_top_share.clamp(min_possible_top, 1.0);
    let rem_total = (1.0 - top_share).max(0.0);
    let m = miner_count - 1;

    if rem_total <= 1e-15 {
        let mut shares = vec![0.0; miner_count];
        shares[0] = 1.0;
        return shares;
    }

    // Uniform baseline among remaining miners
    let uniform = rem_total / (m as f64);

    // If requested top_share is effectively uniform, return uniform distribution
    if (top_share - min_possible_top).abs() < 1e-12 {
        return vec![min_possible_top; miner_count];
    }

    // Otherwise apply a mild deterministic rank taper among remaining miners,
    // blended so no remaining miner exceeds `top_share`.
    let mut raw_weights = Vec::with_capacity(m);
    let mut weight_sum = 0.0;
    for rank in 0..m {
        let w = 1.0 / ((rank as f64) + 2.0).powf(0.55);
        raw_weights.push(w);
        weight_sum += w;
    }

    let max_tapered_share = (raw_weights[0] / weight_sum) * rem_total;
    let blend = if max_tapered_share > top_share && (max_tapered_share - uniform) > 1e-15 {
        ((top_share - uniform) / (max_tapered_share - uniform)).clamp(0.0, 1.0)
    } else {
        1.0
    };

    let mut shares = Vec::with_capacity(miner_count);
    shares.push(top_share);
    for w in raw_weights {
        let tapered = (w / weight_sum) * rem_total;
        let s = uniform * (1.0 - blend) + tapered * blend;
        shares.push(s);
    }

    // Normalize minor floating drift while preserving exact sum = 1.0
    let sum: f64 = shares.iter().sum();
    if sum > 0.0 {
        for s in &mut shares {
            *s /= sum;
        }
    }
    shares
}

/// Computes Gini coefficient on non-negative shares/balances in `[0.0, 1.0]`.
pub fn compute_gini(values: &[f64]) -> f64 {
    let n = values.len();
    if n <= 1 {
        return 0.0;
    }
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| *v >= 0.0).collect();
    if sorted.len() <= 1 {
        return 0.0;
    }
    sorted.sort_by(|a, b| a.total_cmp(b));
    let total: f64 = sorted.iter().sum();
    if total <= 0.0 {
        return 0.0;
    }
    let n_f = sorted.len() as f64;
    let weighted_sum: f64 = sorted
        .iter()
        .enumerate()
        .map(|(idx, val)| ((idx + 1) as f64) * val)
        .sum();
    let gini = (2.0 * weighted_sum) / (n_f * total) - (n_f + 1.0) / n_f;
    gini.clamp(0.0, 1.0)
}

/// Computes Herfindahl-Hirschman Index on `0..=10_000` scale from fractional shares summing to `1.0`.
pub fn compute_hhi(shares: &[f64]) -> f64 {
    if shares.is_empty() {
        return 0.0;
    }
    let total: f64 = shares.iter().sum();
    if total <= 0.0 {
        return 0.0;
    }
    let hhi: f64 = shares
        .iter()
        .map(|s| {
            let norm = s / total;
            norm * norm * 10_000.0
        })
        .sum();
    hhi.clamp(0.0, 10_000.0)
}

/// Computes Nakamoto coefficient: minimum number of top participants exceeding 50% cumulative share.
pub fn compute_nakamoto_coefficient(shares: &[f64]) -> usize {
    if shares.is_empty() {
        return 0;
    }
    let mut desc = shares.to_vec();
    desc.sort_by(|a, b| b.total_cmp(a));
    let total: f64 = desc.iter().sum();
    if total <= 0.0 {
        return 0;
    }
    let mut cum = 0.0;
    for (idx, s) in desc.iter().enumerate() {
        cum += s / total;
        if cum > 0.50 {
            return idx + 1;
        }
    }
    desc.len()
}

/// Evaluates concentration metrics from miner count and requested top-1 concentration %.
pub fn evaluate_miner_concentration(
    miner_count: usize,
    requested_top_share_pct: f64,
) -> ConcentrationMetrics {
    let shares = build_miner_shares(miner_count, requested_top_share_pct / 100.0);
    let effective_top = shares.first().copied().unwrap_or(0.0) * 100.0;
    let top10 = shares.iter().take(10).sum::<f64>() * 100.0;
    let gini = compute_gini(&shares);
    let hhi = compute_hhi(&shares);
    let nakamoto = compute_nakamoto_coefficient(&shares);

    ConcentrationMetrics {
        miner_count,
        requested_top_share_pct,
        effective_top_share_pct: effective_top,
        top10_share_pct: top10,
        gini_coefficient: gini,
        hhi,
        nakamoto_coefficient: nakamoto,
        majority_capture_risk: effective_top >= 50.0 || nakamoto <= 1,
        sybil_caveat: SYBIL_CAVEAT_MSG.to_string(),
    }
}

/// Computes concentration metrics strictly from `AddressRole::Miner` entries in an address ledger,
/// ignoring `Pool`, `TreasuryVault`, `Exchange`, and `BridgeVault` addresses.
pub fn evaluate_address_book_miner_concentration(
    addresses: &[TrackedAddress],
) -> ConcentrationMetrics {
    let miner_balances: Vec<f64> = addresses
        .iter()
        .filter(|a| a.role.counts_toward_miner_decentralization())
        .map(|a| (a.liquid_balance_pulse + a.vesting_locked_pulse) as f64)
        .collect();
    let total: f64 = miner_balances.iter().sum();
    let mut shares: Vec<f64> = if total > 0.0 {
        miner_balances.iter().map(|b| b / total).collect()
    } else if !miner_balances.is_empty() {
        vec![1.0 / (miner_balances.len() as f64); miner_balances.len()]
    } else {
        Vec::new()
    };
    shares.sort_by(|a, b| b.total_cmp(a));
    let top1 = shares.first().copied().unwrap_or(0.0) * 100.0;
    let top10 = shares.iter().take(10).sum::<f64>() * 100.0;
    let gini = compute_gini(&shares);
    let hhi = compute_hhi(&shares);
    let nakamoto = compute_nakamoto_coefficient(&shares);

    ConcentrationMetrics {
        miner_count: shares.len(),
        requested_top_share_pct: top1,
        effective_top_share_pct: top1,
        top10_share_pct: top10,
        gini_coefficient: gini,
        hhi,
        nakamoto_coefficient: nakamoto,
        majority_capture_risk: top1 >= 50.0 || nakamoto <= 1,
        sybil_caveat: SYBIL_CAVEAT_MSG.to_string(),
    }
}
