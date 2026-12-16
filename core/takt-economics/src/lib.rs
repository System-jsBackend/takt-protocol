//! TAKT Protocol Core 2.0 — Phase 8 Economic Simulation & Stress-Testing Engine.
//!
//! Simulates Emission Models A..F across durations `24h..20y`, miner counts `1..10_000`,
//! hash concentrations `1%..80%`, sell pressures `1%..100%`, and extreme stress scenarios,
//! while keeping live `takt-core` consensus rules completely untouched.

pub mod accounting;
pub mod concentration;
pub mod error;
pub mod liquidity;
pub mod models;
pub mod reports;
pub mod scenarios;
pub mod simulator;

pub use accounting::{AddressRole, EconomicSupplyLedger, TrackedAddress};
pub use concentration::{
    build_miner_shares, compute_gini, compute_hhi, compute_nakamoto_coefficient,
    evaluate_address_book_miner_concentration, evaluate_miner_concentration, ConcentrationMetrics,
};
pub use error::{EconomicsError, Result};
pub use liquidity::{
    evaluate_single_sell_slippage, simulate_liquidity_horizon, AssumedUniV3PoolConfig,
    LiquiditySimulationResult, SingleSwapSlippageMetrics, ASSUMED_SYNTHETIC_UNIV3_LABEL,
    CONSTANT_PRODUCT_BENCHMARK_LABEL,
};
pub use models::{
    pulse_to_takt_f64, simulate_emission_horizon, verify_takt_core_constants,
    ConsensusConstantsSnapshot, DecayCurve, EmissionHorizonTotals, EmissionModel, EmissionParams,
    VestingCheckpoint, VestingParams, BLOCKS_PER_DAY, TWO_YEAR_HALVING_BLOCKS, VESTING_90D_BLOCKS,
};
pub use reports::write_all_reports;
pub use scenarios::{
    DemandRegime, Duration, FailureReason, ScenarioConfig, StressScenarioKind,
    DEFAULT_INITIAL_PRICE_USD, HASH_CONCENTRATIONS_PCT, MINER_COUNTS,
    MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR, SELL_PRESSURES_PCT,
};
pub use simulator::{
    run_full_simulation_suite, run_simulation, suite_to_csv, FullSimulationSuite, ModelSummary,
    ModelTimelineRow, SimulationResult,
};
