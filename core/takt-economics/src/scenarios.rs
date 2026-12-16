//! Simulation durations, stress scenarios, parameter grids, and failure-mode detectors.

use serde::{Deserialize, Serialize};
use takt_core::constants::{BASE_TX_FEE_PULSE, PULSE_PER_TAKT};

use crate::liquidity::AssumedUniV3PoolConfig;
use crate::models::{EmissionModel, BLOCKS_PER_DAY};

/// Standard initial reference price used for synthetic USD valuation & pool seeding.
pub const DEFAULT_INITIAL_PRICE_USD: f64 = 0.50;

/// Minimum annualized PoW security budget (USD) required to deter casual GPU/CPU rent-attacks.
pub const MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR: f64 = 50_000.0;

/// Simulation horizons required by Phase 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Duration {
    H24,
    D7,
    D30,
    D90,
    Y1,
    Y5,
    Y10,
    Y20,
}

impl Duration {
    pub const ALL: [Duration; 8] = [
        Duration::H24,
        Duration::D7,
        Duration::D30,
        Duration::D90,
        Duration::Y1,
        Duration::Y5,
        Duration::Y10,
        Duration::Y20,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::H24 => "24h",
            Self::D7 => "7d",
            Self::D30 => "30d",
            Self::D90 => "90d",
            Self::Y1 => "1y",
            Self::Y5 => "5y",
            Self::Y10 => "10y",
            Self::Y20 => "20y",
        }
    }

    pub fn days(self) -> u64 {
        match self {
            Self::H24 => 1,
            Self::D7 => 7,
            Self::D30 => 30,
            Self::D90 => 90,
            Self::Y1 => 365,
            Self::Y5 => 1_825,
            Self::Y10 => 3_650,
            Self::Y20 => 7_300,
        }
    }

    pub fn blocks(self) -> u64 {
        self.days() * BLOCKS_PER_DAY
    }
}

/// Grid values mandated for sensitivity sweeps.
pub const MINER_COUNTS: [usize; 5] = [1, 10, 100, 1_000, 10_000];
pub const HASH_CONCENTRATIONS_PCT: [f64; 5] = [1.0, 10.0, 25.0, 50.0, 80.0];
pub const SELL_PRESSURES_PCT: [f64; 4] = [1.0, 10.0, 50.0, 100.0];

/// Demand regime presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DemandRegime {
    LowDemand,
    BaselineBalanced,
    HighDemand,
    ZeroNewBuyDemand,
}

impl DemandRegime {
    pub fn label(self) -> &'static str {
        match self {
            Self::LowDemand => "low_demand",
            Self::BaselineBalanced => "baseline_balanced",
            Self::HighDemand => "high_demand",
            Self::ZeroNewBuyDemand => "zero_new_buy_demand",
        }
    }

    pub fn daily_buy_demand_usd(self) -> f64 {
        match self {
            Self::LowDemand => 500.0,
            Self::BaselineBalanced => 10_000.0,
            Self::HighDemand => 50_000.0,
            Self::ZeroNewBuyDemand => 0.0,
        }
    }

    pub fn tx_fees_per_block_pulse(self) -> u128 {
        match self {
            Self::LowDemand => 2 * BASE_TX_FEE_PULSE, // 0.0002 TAKT/block
            Self::BaselineBalanced => 20_000_000_000, // 0.02 TAKT/block
            Self::HighDemand => PULSE_PER_TAKT / 5,   // 0.20 TAKT/block
            Self::ZeroNewBuyDemand => BASE_TX_FEE_PULSE, // 0.0001 TAKT/block
        }
    }
}

/// Named economic stress-test scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StressScenarioKind {
    BaselineBalanced,
    LowUserDemand,
    HighUserDemand,
    MinerExit,
    LowFeeRevenue,
    LargeRewardAccumulation,
    ProlongedLowLiquidity,
    ZeroNewBuyDemand100Sell,
    HashMajorityCapture80Pct,
    SingleMinerMonopoly,
}

impl StressScenarioKind {
    pub const ALL: [StressScenarioKind; 10] = [
        Self::BaselineBalanced,
        Self::LowUserDemand,
        Self::HighUserDemand,
        Self::MinerExit,
        Self::LowFeeRevenue,
        Self::LargeRewardAccumulation,
        Self::ProlongedLowLiquidity,
        Self::ZeroNewBuyDemand100Sell,
        Self::HashMajorityCapture80Pct,
        Self::SingleMinerMonopoly,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::BaselineBalanced => "baseline_balanced",
            Self::LowUserDemand => "low_user_demand",
            Self::HighUserDemand => "high_user_demand",
            Self::MinerExit => "miner_exit",
            Self::LowFeeRevenue => "low_fee_revenue",
            Self::LargeRewardAccumulation => "large_reward_accumulation",
            Self::ProlongedLowLiquidity => "prolonged_low_liquidity",
            Self::ZeroNewBuyDemand100Sell => "zero_buy_demand_100pct_sell",
            Self::HashMajorityCapture80Pct => "hash_concentration_80pct",
            Self::SingleMinerMonopoly => "single_miner_monopoly",
        }
    }

    pub fn into_config(self, model: EmissionModel, duration: Duration) -> ScenarioConfig {
        let p0 = DEFAULT_INITIAL_PRICE_USD;
        match self {
            Self::BaselineBalanced => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 10.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 10_000.0,
                tx_fees_per_block_pulse: 20_000_000_000, // 0.02 TAKT/block
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
            Self::LowUserDemand => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 25.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 500.0,
                tx_fees_per_block_pulse: 2 * BASE_TX_FEE_PULSE,
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
            Self::HighUserDemand => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 1_000,
                hash_concentration_pct: 10.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 50_000.0,
                tx_fees_per_block_pulse: PULSE_PER_TAKT / 5, // 0.20 TAKT/block
                pool: AssumedUniV3PoolConfig::high_liquidity(p0),
            },
            Self::MinerExit => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                // Post-exit active miner set drops sharply, driving concentration to 50% and panic selling to 100%
                miner_count: 10,
                hash_concentration_pct: 50.0,
                sell_pressure_pct: 100.0,
                daily_buy_demand_usd: 1_000.0,
                tx_fees_per_block_pulse: 5 * BASE_TX_FEE_PULSE,
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
            Self::LowFeeRevenue => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 10.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 5_000.0,
                tx_fees_per_block_pulse: BASE_TX_FEE_PULSE / 10, // 0.00001 TAKT/block
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
            Self::LargeRewardAccumulation => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 50.0,
                sell_pressure_pct: 1.0, // Heavy hoarding by dominant whale
                daily_buy_demand_usd: 5_000.0,
                tx_fees_per_block_pulse: 5_000_000_000,
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
            Self::ProlongedLowLiquidity => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 25.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 500.0,
                tx_fees_per_block_pulse: 2 * BASE_TX_FEE_PULSE,
                pool: AssumedUniV3PoolConfig::prolonged_low_liquidity(p0),
            },
            Self::ZeroNewBuyDemand100Sell => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 25.0,
                sell_pressure_pct: 100.0,
                daily_buy_demand_usd: 0.0,
                tx_fees_per_block_pulse: BASE_TX_FEE_PULSE,
                pool: AssumedUniV3PoolConfig::prolonged_low_liquidity(p0),
            },
            Self::HashMajorityCapture80Pct => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 100,
                hash_concentration_pct: 80.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 10_000.0,
                tx_fees_per_block_pulse: 20_000_000_000,
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
            Self::SingleMinerMonopoly => ScenarioConfig {
                name: self.label().to_string(),
                model,
                duration,
                miner_count: 1,
                hash_concentration_pct: 100.0,
                sell_pressure_pct: 50.0,
                daily_buy_demand_usd: 10_000.0,
                tx_fees_per_block_pulse: 20_000_000_000,
                pool: AssumedUniV3PoolConfig::standard_liquidity(p0),
            },
        }
    }
}

/// Complete configuration for one simulation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioConfig {
    pub name: String,
    pub model: EmissionModel,
    pub duration: Duration,
    pub miner_count: usize,
    pub hash_concentration_pct: f64,
    pub sell_pressure_pct: f64,
    pub daily_buy_demand_usd: f64,
    pub tx_fees_per_block_pulse: u128,
    pub pool: AssumedUniV3PoolConfig,
}

/// Distinct economic/security failure modes detected by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureReason {
    LiquidityExhaustionAndPriceCollapse,
    CentralizationCaptureRisk,
    InsufficientSecurityBudget,
    SevereSlippageRisk,
    WhaleAccumulationOverhang,
}

impl FailureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LiquidityExhaustionAndPriceCollapse => "LIQUIDITY_EXHAUSTION_PRICE_COLLAPSE",
            Self::CentralizationCaptureRisk => "CENTRALIZATION_51PCT_CAPTURE_RISK",
            Self::InsufficientSecurityBudget => "INSUFFICIENT_SECURITY_BUDGET",
            Self::SevereSlippageRisk => "SEVERE_SLIPPAGE_RISK",
            Self::WhaleAccumulationOverhang => "WHALE_ACCUMULATION_OVERHANG",
        }
    }
}
