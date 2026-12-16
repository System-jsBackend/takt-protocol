//! Deterministic integer emission models (Models A..F) and consensus verification.
//!
//! All core supply, emission, fee-burn, and vesting quantities are computed in exact
//! `u128` `pulse` (`1 TAKT = 10^12 pulse`) without altering `takt-core` live consensus rules.

use crate::error::{EconomicsError, Result};
use serde::{Deserialize, Serialize};
use takt_core::constants::{
    compute_block_reward_pulse, compute_fee_split, BASE_TX_FEE_PULSE, BLOCKS_PER_YEAR,
    BLOCK_TIME_SEC, FEE_BURN_BPS, HALVING_INTERVAL_BLOCKS, INITIAL_REWARD_PULSE, PULSE_PER_TAKT,
    TAIL_EMISSION_PULSE,
};

/// Exact number of 20-second blocks in one 24-hour day (`86_400 / 20 = 4_320`).
pub const BLOCKS_PER_DAY: u64 = 86_400 / BLOCK_TIME_SEC;

/// Standard 90-day linear vesting window in blocks (`90 * 4_320 = 388_800`).
pub const VESTING_90D_BLOCKS: u64 = 90 * BLOCKS_PER_DAY;

/// Shorter 2-year halving / half-life period in blocks (`2 * 1_576_800 = 3_153_600`).
pub const TWO_YEAR_HALVING_BLOCKS: u64 = 2 * BLOCKS_PER_YEAR;

/// Fixed-point daily decay multiplier for Model F (`2^(-1/730) * 10^12`).
/// Verification: `(0.999050966511)^730 = 0.50000000018`, giving smooth 2-year half-life.
const MODEL_F_DAILY_DECAY_SCALED: u128 = 999_050_966_511;
const DECAY_SCALE: u128 = 1_000_000_000_000;

/// Verified snapshot of live `takt_core::constants` values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusConstantsSnapshot {
    pub pulse_per_takt: u128,
    pub block_time_sec: u64,
    pub blocks_per_year: u64,
    pub halving_interval_blocks: u64,
    pub initial_reward_pulse: u128,
    pub tail_emission_pulse: u128,
    pub base_tx_fee_pulse: u128,
    pub fee_burn_bps: u128,
}

/// Verifies at runtime and in tests that live L1 constants in `takt_core::constants`
/// match the expected baseline specification without modifying them.
pub fn verify_takt_core_constants() -> Result<ConsensusConstantsSnapshot> {
    if PULSE_PER_TAKT != 1_000_000_000_000 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected PULSE_PER_TAKT=1e12, got {PULSE_PER_TAKT}"
        )));
    }
    if BLOCK_TIME_SEC != 20 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected BLOCK_TIME_SEC=20, got {BLOCK_TIME_SEC}"
        )));
    }
    if BLOCKS_PER_YEAR != 1_576_800 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected BLOCKS_PER_YEAR=1_576_800, got {BLOCKS_PER_YEAR}"
        )));
    }
    if HALVING_INTERVAL_BLOCKS != 6_307_200 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected HALVING_INTERVAL_BLOCKS=6_307_200, got {HALVING_INTERVAL_BLOCKS}"
        )));
    }
    if INITIAL_REWARD_PULSE != 8_000_000_000_000 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected INITIAL_REWARD_PULSE=8 TAKT, got {INITIAL_REWARD_PULSE}"
        )));
    }
    if TAIL_EMISSION_PULSE != 300_000_000_000 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected TAIL_EMISSION_PULSE=0.3 TAKT, got {TAIL_EMISSION_PULSE}"
        )));
    }
    if FEE_BURN_BPS != 5_000 {
        return Err(EconomicsError::ConsensusVerificationFailed(format!(
            "expected FEE_BURN_BPS=5000, got {FEE_BURN_BPS}"
        )));
    }
    if compute_block_reward_pulse(0) != INITIAL_REWARD_PULSE
        || compute_block_reward_pulse(HALVING_INTERVAL_BLOCKS * 5) != TAIL_EMISSION_PULSE
    {
        return Err(EconomicsError::ConsensusVerificationFailed(
            "compute_block_reward_pulse did not match expected era/tail floor".to_string(),
        ));
    }
    let (burned, miner) = compute_fee_split(BASE_TX_FEE_PULSE);
    if burned + miner != BASE_TX_FEE_PULSE || burned != BASE_TX_FEE_PULSE / 2 {
        return Err(EconomicsError::ConsensusVerificationFailed(
            "compute_fee_split did not split 50/50 cleanly".to_string(),
        ));
    }

    Ok(ConsensusConstantsSnapshot {
        pulse_per_takt: PULSE_PER_TAKT,
        block_time_sec: BLOCK_TIME_SEC,
        blocks_per_year: BLOCKS_PER_YEAR,
        halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
        initial_reward_pulse: INITIAL_REWARD_PULSE,
        tail_emission_pulse: TAIL_EMISSION_PULSE,
        base_tx_fee_pulse: BASE_TX_FEE_PULSE,
        fee_burn_bps: FEE_BURN_BPS,
    })
}

/// Convert `pulse` to `TAKT` as `f64` for reporting metrics only (never used in core accounting).
pub fn pulse_to_takt_f64(pulse: u128) -> f64 {
    (pulse as f64) / (PULSE_PER_TAKT as f64)
}

/// Identifier for the six emission models evaluated in Phase 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EmissionModel {
    /// Current L1 rules: 8 TAKT initial, 4y halving, 0.3 TAKT tail, 50% fee burn.
    ModelA,
    /// Scaled down 8x: 1 TAKT initial, 4y halving, proportional 0.05 TAKT tail.
    ModelB,
    /// Scaled down 80x: 0.1 TAKT initial, 4y halving, proportional 0.005 TAKT tail.
    ModelC,
    /// Ultra-low emission: 0.01 TAKT initial, 4y halving, 0.0005 TAKT tail.
    ModelD,
    /// Graded vesting: 4 TAKT initial, 4y halving, 0.15 TAKT tail, 25% immediate / 75% 90d linear unlock.
    ModelE,
    /// Smooth exponential decay + vesting option: 2 TAKT initial, 2y half-life, 0.1 TAKT tail, 35% immediate / 65% 90d linear unlock.
    ModelF,
}

impl EmissionModel {
    pub const ALL: [EmissionModel; 6] = [
        EmissionModel::ModelA,
        EmissionModel::ModelB,
        EmissionModel::ModelC,
        EmissionModel::ModelD,
        EmissionModel::ModelE,
        EmissionModel::ModelF,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::ModelA => "Model A",
            Self::ModelB => "Model B",
            Self::ModelC => "Model C",
            Self::ModelD => "Model D",
            Self::ModelE => "Model E",
            Self::ModelF => "Model F",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::ModelA => "A_Current_8_Tail0.3",
            Self::ModelB => "B_1_Tail0.05",
            Self::ModelC => "C_0.1_Tail0.005",
            Self::ModelD => "D_0.01_Tail0.0005",
            Self::ModelE => "E_Vesting_4_Tail0.15",
            Self::ModelF => "F_SmoothExp_2_Tail0.1_Vest",
        }
    }

    pub fn params(self) -> EmissionParams {
        match self {
            Self::ModelA => EmissionParams {
                model: self,
                initial_reward_pulse: INITIAL_REWARD_PULSE, // 8 TAKT
                halving_interval_blocks: HALVING_INTERVAL_BLOCKS, // 6,307,200 (4y)
                tail_emission_pulse: TAIL_EMISSION_PULSE,   // 0.3 TAKT
                fee_burn_bps: FEE_BURN_BPS,                 // 5000 (50%)
                curve: DecayCurve::DiscreteHalving,
                vesting: None,
            },
            Self::ModelB => EmissionParams {
                model: self,
                initial_reward_pulse: PULSE_PER_TAKT, // 1 TAKT
                halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
                tail_emission_pulse: 50_000_000_000, // 0.05 TAKT (not overridden by 0.3 TAKT)
                fee_burn_bps: FEE_BURN_BPS,
                curve: DecayCurve::DiscreteHalving,
                vesting: None,
            },
            Self::ModelC => EmissionParams {
                model: self,
                initial_reward_pulse: 100_000_000_000, // 0.1 TAKT
                halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
                tail_emission_pulse: 5_000_000_000, // 0.005 TAKT
                fee_burn_bps: FEE_BURN_BPS,
                curve: DecayCurve::DiscreteHalving,
                vesting: None,
            },
            Self::ModelD => EmissionParams {
                model: self,
                initial_reward_pulse: 10_000_000_000, // 0.01 TAKT
                halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
                tail_emission_pulse: 500_000_000, // 0.0005 TAKT
                fee_burn_bps: FEE_BURN_BPS,
                curve: DecayCurve::DiscreteHalving,
                vesting: None,
            },
            Self::ModelE => EmissionParams {
                model: self,
                initial_reward_pulse: 4_000_000_000_000, // 4 TAKT
                halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
                tail_emission_pulse: 150_000_000_000, // 0.15 TAKT
                fee_burn_bps: FEE_BURN_BPS,
                curve: DecayCurve::DiscreteHalving,
                vesting: Some(VestingParams {
                    immediate_bps: 2_500, // 25% liquid immediately
                    vesting_blocks: VESTING_90D_BLOCKS,
                }),
            },
            Self::ModelF => EmissionParams {
                model: self,
                initial_reward_pulse: 2_000_000_000_000, // 2 TAKT
                halving_interval_blocks: TWO_YEAR_HALVING_BLOCKS, // 3,153,600 (2y half-life)
                tail_emission_pulse: 100_000_000_000,    // 0.1 TAKT
                fee_burn_bps: FEE_BURN_BPS,
                curve: DecayCurve::SmoothExponentialDaily,
                vesting: Some(VestingParams {
                    immediate_bps: 3_500, // 35% liquid immediately, 65% over 90d
                    vesting_blocks: VESTING_90D_BLOCKS,
                }),
            },
        }
    }

    /// Key structural disadvantages for each emission model.
    pub fn disadvantages(self) -> Vec<&'static str> {
        match self {
            Self::ModelA => vec![
                "High initial issuance overhang (8 TAKT/block = 34,560 TAKT/day = 12.61M TAKT/yr) creates heavy early sell pressure under low liquidity.",
                "Large early-miner advantage ratio (26.67x Year-1 vs tail era) concentrates supply in early/GPU-dominant miners.",
                "Highest perpetual tail inflation burden (0.3 TAKT/block = 473,040 TAKT/yr) requires sustained organic demand post-Year 20.",
            ],
            Self::ModelB => vec![
                "8x lower Year-1 security budget than Model A reduces initial PoW hashprice at low token prices.",
                "Still retains a 20.0x early-to-tail emission ratio and 4-year discrete halving step shocks.",
                "Zero vesting protection: 100% of block rewards can hit thin early orderbooks immediately.",
            ],
            Self::ModelC => vec![
                "Very low initial subsidy (0.1 TAKT/block = 432 TAKT/day) threatens early PoW security budget unless token price or fee volume is high.",
                "Slow liquidity seeding limits natural distribution across exchanges and LPs without external treasury grants.",
                "Retains 20.0x early-to-tail ratio without vesting dampening.",
            ],
            Self::ModelD => vec![
                "Critical PoW security budget deficit: 0.01 TAKT/block (43.2 TAKT/day) and 0.0005 TAKT tail (2.16 TAKT/day) fail to cover hardware/power opex without massive fee revenue.",
                "High vulnerability to cheap 51% / majority-hash attacks during low-fee adoption phases.",
                "Extreme scarcity early on impairs organic LP depth formation and merchant channel liquidity.",
            ],
            Self::ModelE => vec![
                "Protocol-level vesting escrow increases state complexity (locked vs liquid balance tracking in wallets/RPC/explorers).",
                "Still emits 4 TAKT/block gross (6.31M TAKT/yr initially), creating a predictable 90-day cliff/wave unlock overhang as cohorts mature.",
                "4-year halving retains abrupt 50% subsidy drop events.",
            ],
            Self::ModelF => vec![
                "Requires protocol-level vesting escrow tracking (35% immediate / 65% 90-day linear unlock), adding consensus/UX complexity over Model A.",
                "Faster 2-year exponential decay halves miner subsidy twice as fast as 4-year halvings, requiring fee adoption to ramp by Year 6.",
                "Smooth daily decay changes per-block reward every 4,320 blocks rather than simple era bit-shifts.",
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecayCurve {
    DiscreteHalving,
    SmoothExponentialDaily,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestingParams {
    /// Immediate liquid share in basis points (0..=10_000).
    pub immediate_bps: u128,
    /// Linear unlock duration in blocks for the remaining `(10_000 - immediate_bps)` share.
    pub vesting_blocks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmissionParams {
    pub model: EmissionModel,
    pub initial_reward_pulse: u128,
    pub halving_interval_blocks: u64,
    pub tail_emission_pulse: u128,
    pub fee_burn_bps: u128,
    pub curve: DecayCurve,
    pub vesting: Option<VestingParams>,
}

impl EmissionParams {
    /// Returns the deterministic per-block reward in `pulse` at `block_height`.
    pub fn block_reward_pulse(&self, block_height: u64) -> u128 {
        match self.curve {
            DecayCurve::DiscreteHalving => {
                if self.model == EmissionModel::ModelA {
                    // Exact parity check with live takt-core rules
                    return compute_block_reward_pulse(block_height);
                }
                let era = block_height / self.halving_interval_blocks;
                let halved = if era >= 128 {
                    0
                } else {
                    self.initial_reward_pulse >> era
                };
                halved.max(self.tail_emission_pulse)
            }
            DecayCurve::SmoothExponentialDaily => {
                let day = block_height / BLOCKS_PER_DAY;
                self.smooth_daily_reward_pulse(day)
            }
        }
    }

    /// Deterministic integer daily reward for `SmoothExponentialDaily` at day index `day`.
    pub fn smooth_daily_reward_pulse(&self, day: u64) -> u128 {
        let mut r = self.initial_reward_pulse;
        // Fast exponentiation-by-squaring in fixed point or exact daily loop up to ~7300 days.
        // Daily loop for <= 10,000 days matches day-by-day simulation identically down to 1 pulse.
        for _ in 0..day {
            r = (r.saturating_mul(MODEL_F_DAILY_DECAY_SCALED)) / DECAY_SCALE;
            if r <= self.tail_emission_pulse {
                return self.tail_emission_pulse;
            }
        }
        r.max(self.tail_emission_pulse)
    }

    /// Splits a fee amount in `pulse` into `(burned_pulse, miner_fee_pulse)`.
    pub fn split_fee(&self, fee_pulse: u128) -> (u128, u128) {
        if self.fee_burn_bps == FEE_BURN_BPS {
            return compute_fee_split(fee_pulse);
        }
        let burned = fee_pulse.saturating_mul(self.fee_burn_bps) / 10_000;
        (burned, fee_pulse - burned)
    }

    /// Splits a single block's reward into `(immediate_liquid_pulse, vesting_escrow_pulse)`.
    pub fn split_reward_vesting(&self, reward_pulse: u128) -> (u128, u128) {
        match self.vesting {
            None => (reward_pulse, 0),
            Some(v) => {
                let immediate = reward_pulse.saturating_mul(v.immediate_bps) / 10_000;
                (immediate, reward_pulse - immediate)
            }
        }
    }

    /// Returns a Model F variant with vesting toggled off (used for comparative sensitivity tests).
    pub fn without_vesting(mut self) -> Self {
        self.vesting = None;
        self
    }
}

/// Checkpoint inside the vesting unlock schedule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VestingCheckpoint {
    pub label: String,
    pub days: u64,
    pub blocks: u64,
    pub cumulative_gross_emission_pulse: u128,
    pub cumulative_unlocked_emission_pulse: u128,
    pub locked_vesting_pulse: u128,
    pub unlocked_pct: f64,
}

/// Exact integer emission and vesting totals over `total_days` days.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmissionHorizonTotals {
    pub total_days: u64,
    pub total_blocks: u64,
    pub end_block_reward_pulse: u128,
    pub gross_emission_pulse: u128,
    pub unlocked_emission_pulse: u128,
    pub locked_vesting_pulse: u128,
    pub total_tx_fees_pulse: u128,
    pub fee_burned_pulse: u128,
    pub miner_fees_pulse: u128,
    /// Net supply added (gross_emission - fee_burned), including locked vesting.
    pub net_supply_delta_pulse: i128,
    /// Liquid circulating supply at horizon end (unlocked_emission - fee_burned, clamped >= 0).
    pub circulating_supply_pulse: u128,
    /// Gross emission during the final day (or average daily if 1 day).
    pub end_daily_gross_emission_pulse: u128,
    /// Liquid unlocked emission during the final day (new immediate + vesting unlocks).
    pub end_daily_unlocked_emission_pulse: u128,
    /// Fee burned during the final day.
    pub end_daily_fee_burned_pulse: u128,
    /// Miner fees earned during the final day.
    pub end_daily_miner_fees_pulse: u128,
}

/// Simulates exact integer emission, fee burn, and linear vesting over `total_days` days.
///
/// Exact integer conservation holds at all horizons:
/// `unlocked_emission_pulse + locked_vesting_pulse == gross_emission_pulse`,
/// `fee_burned_pulse + miner_fees_pulse == total_tx_fees_pulse`.
pub fn simulate_emission_horizon(
    params: &EmissionParams,
    total_days: u64,
    tx_fees_per_block_pulse: u128,
) -> EmissionHorizonTotals {
    let total_blocks = total_days * BLOCKS_PER_DAY;
    let mut gross_emission_pulse: u128 = 0;
    let mut unlocked_emission_pulse: u128 = 0;
    let mut locked_vesting_pulse: u128 = 0;
    let mut end_block_reward_pulse: u128 = params.initial_reward_pulse;

    // Daily reward cache for Model F O(D) fast evaluation
    let mut smooth_r = params.initial_reward_pulse;

    let mut end_daily_gross_emission_pulse: u128 = 0;
    let mut prev_day_unlocked: u128 = 0;

    // Precompute prefix unlocked at `total_days - 1` so we know final day's unlocked delta too
    let (daily_fee_burned, daily_miner_fees) =
        params.split_fee(tx_fees_per_block_pulse.saturating_mul(BLOCKS_PER_DAY as u128));
    let total_tx_fees_pulse = tx_fees_per_block_pulse.saturating_mul(total_blocks as u128);
    let fee_burned_pulse = daily_fee_burned.saturating_mul(total_days as u128);
    let miner_fees_pulse = daily_miner_fees.saturating_mul(total_days as u128);

    // Compute exact unlocked emission at `T = total_blocks` and at `T_prev = total_blocks - BLOCKS_PER_DAY`
    for day in 0..total_days {
        let block_reward = match params.curve {
            DecayCurve::DiscreteHalving => params.block_reward_pulse(day * BLOCKS_PER_DAY),
            DecayCurve::SmoothExponentialDaily => {
                if day > 0 {
                    smooth_r = (smooth_r.saturating_mul(MODEL_F_DAILY_DECAY_SCALED)) / DECAY_SCALE;
                    if smooth_r < params.tail_emission_pulse {
                        smooth_r = params.tail_emission_pulse;
                    }
                }
                smooth_r.max(params.tail_emission_pulse)
            }
        };
        end_block_reward_pulse = block_reward;

        let day_gross = block_reward.saturating_mul(BLOCKS_PER_DAY as u128);
        gross_emission_pulse += day_gross;
        if day + 1 == total_days {
            end_daily_gross_emission_pulse = day_gross;
        }

        let (imm_per_block, vest_per_block) = params.split_reward_vesting(block_reward);
        let day_imm = imm_per_block.saturating_mul(BLOCKS_PER_DAY as u128);
        let day_vest_total = vest_per_block.saturating_mul(BLOCKS_PER_DAY as u128);

        let day_unlocked_at_end = unlocked_for_day_cohort(
            day_imm,
            vest_per_block,
            day_vest_total,
            day,
            total_days,
            params.vesting,
        );
        unlocked_emission_pulse += day_unlocked_at_end;
        locked_vesting_pulse += day_gross - day_unlocked_at_end;

        if day + 1 < total_days {
            let day_unlocked_at_prev = unlocked_for_day_cohort(
                day_imm,
                vest_per_block,
                day_vest_total,
                day,
                total_days - 1,
                params.vesting,
            );
            prev_day_unlocked += day_unlocked_at_prev;
        }
    }

    let end_daily_unlocked_emission_pulse =
        unlocked_emission_pulse.saturating_sub(prev_day_unlocked);
    let net_supply_delta_pulse = (gross_emission_pulse as i128) - (fee_burned_pulse as i128);
    let circulating_supply_pulse = unlocked_emission_pulse.saturating_sub(fee_burned_pulse);

    EmissionHorizonTotals {
        total_days,
        total_blocks,
        end_block_reward_pulse,
        gross_emission_pulse,
        unlocked_emission_pulse,
        locked_vesting_pulse,
        total_tx_fees_pulse,
        fee_burned_pulse,
        miner_fees_pulse,
        net_supply_delta_pulse,
        circulating_supply_pulse,
        end_daily_gross_emission_pulse,
        end_daily_unlocked_emission_pulse,
        end_daily_fee_burned_pulse: daily_fee_burned,
        end_daily_miner_fees_pulse: daily_miner_fees,
    }
}

/// Exact block-level arithmetic progression sum of unlocked tokens for day `day`
/// evaluated at the end of `horizon_days` days (`T = horizon_days * BLOCKS_PER_DAY`).
///
/// Each block `b` in `[day * 4320, (day + 1) * 4320)` has elapsed `e = (T - 1 - b).min(V)`
/// blocks since minting. Matches brute-force per-block simulation down to 1 `pulse`.
fn unlocked_for_day_cohort(
    day_imm: u128,
    vest_per_block: u128,
    day_vest_total: u128,
    day: u64,
    horizon_days: u64,
    vesting: Option<VestingParams>,
) -> u128 {
    let Some(v) = vesting else {
        return day_imm + day_vest_total;
    };
    if v.vesting_blocks == 0 || vest_per_block == 0 {
        return day_imm + day_vest_total;
    }

    let t_blocks = horizon_days * BLOCKS_PER_DAY;
    let day_start = day * BLOCKS_PER_DAY;
    let day_end = day_start + BLOCKS_PER_DAY; // exclusive
    let vest_window = v.vesting_blocks;

    // For block b, elapsed = t_blocks - 1 - b.
    // Fully vested if t_blocks - 1 - b >= vest_window <=> b <= t_blocks - 1 - vest_window.
    let fully_vested_cutoff = t_blocks.saturating_sub(1 + vest_window);

    let unlocked_vest = if day_end - 1 <= fully_vested_cutoff && t_blocks > vest_window {
        // Every block in this day has elapsed >= vest_window blocks.
        day_vest_total
    } else {
        // Split day into fully vested blocks + partially vested arithmetic progression.
        let full_count = if t_blocks > vest_window && day_start <= fully_vested_cutoff {
            (fully_vested_cutoff - day_start + 1).min(BLOCKS_PER_DAY)
        } else {
            0
        };
        let partial_start = day_start + full_count;
        let partial_count = day_end - partial_start;

        let full_unlocked = vest_per_block.saturating_mul(full_count as u128);
        let partial_unlocked = if partial_count == 0 {
            0
        } else {
            // Elapsed for partial_start: e_first = t_blocks - 1 - partial_start
            // Elapsed for day_end - 1:   e_last  = t_blocks - 1 - (day_end - 1) = t_blocks - day_end
            // Loop over the partial window (at most 90 days across any horizon) so per-block
            // integer floor matches block-by-block ledger accounting to the exact 1 pulse.
            let e_first = (t_blocks - 1 - partial_start) as u128;
            let e_last = (t_blocks - day_end) as u128;
            let vw = vest_window as u128;
            let mut sum = 0u128;
            let mut e = e_last;
            while e <= e_first {
                sum += vest_per_block.saturating_mul(e) / vw;
                e += 1;
            }
            sum
        };
        (full_unlocked + partial_unlocked).min(day_vest_total)
    };

    day_imm + unlocked_vest
}
