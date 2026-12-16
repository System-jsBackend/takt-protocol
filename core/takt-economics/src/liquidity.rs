//! Synthetic Uniswap V3 concentrated-range liquidity model & constant-product benchmark.
//!
//! IMPORTANT DISCLOSURE:
//! No live Uniswap V3 tick/liquidity snapshot is embedded in this repository. All Uniswap V3
//! `[p_low, p_high]` parameters and pool depths here are explicitly marked **ASSUMED/SYNTHETIC**,
//! and the constant-product `x * y = k` benchmark is explicitly separated and NEVER presented as
//! an exact Uniswap V3 result.

use serde::{Deserialize, Serialize};

pub const ASSUMED_SYNTHETIC_UNIV3_LABEL: &str = "ASSUMED_SYNTHETIC_UNIV3_NO_LIVE_TICK_DATA";
pub const CONSTANT_PRODUCT_BENCHMARK_LABEL: &str =
    "CONSTANT_PRODUCT_XYK_APPROXIMATION_NOT_EXACT_UNIV3";

/// Assumed/synthetic single-range Uniswap V3 pool configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssumedUniV3PoolConfig {
    /// Explicit synthetic marker (always true in this repo).
    pub is_assumed_synthetic: bool,
    pub assumption_label: String,
    pub initial_price_usd: f64,
    /// Lower bound of concentrated liquidity range `[p_low, p_high]`.
    pub p_low_usd: f64,
    /// Upper bound of concentrated liquidity range `[p_low, p_high]`.
    pub p_high_usd: f64,
    /// Initial USDC/quote reserves active between `p_low` and `initial_price`.
    pub initial_quote_depth_usd: f64,
    /// Pool swap fee in basis points (e.g., 30 bps = 0.30%).
    pub fee_bps: f64,
}

impl AssumedUniV3PoolConfig {
    pub fn standard_liquidity(initial_price_usd: f64) -> Self {
        Self {
            is_assumed_synthetic: true,
            assumption_label: ASSUMED_SYNTHETIC_UNIV3_LABEL.to_string(),
            initial_price_usd,
            p_low_usd: initial_price_usd * 0.20, // -80% lower tick bound
            p_high_usd: initial_price_usd * 5.00, // +400% upper tick bound
            initial_quote_depth_usd: 150_000.0,
            fee_bps: 30.0,
        }
    }

    pub fn prolonged_low_liquidity(initial_price_usd: f64) -> Self {
        Self {
            is_assumed_synthetic: true,
            assumption_label: ASSUMED_SYNTHETIC_UNIV3_LABEL.to_string(),
            initial_price_usd,
            p_low_usd: initial_price_usd * 0.25,
            p_high_usd: initial_price_usd * 4.00,
            initial_quote_depth_usd: 10_000.0, // Thin $10k quote depth
            fee_bps: 30.0,
        }
    }

    pub fn high_liquidity(initial_price_usd: f64) -> Self {
        Self {
            is_assumed_synthetic: true,
            assumption_label: ASSUMED_SYNTHETIC_UNIV3_LABEL.to_string(),
            initial_price_usd,
            p_low_usd: initial_price_usd * 0.15,
            p_high_usd: initial_price_usd * 6.00,
            initial_quote_depth_usd: 500_000.0,
            fee_bps: 30.0,
        }
    }
}

/// Result of swapping a single sell order on both the synthetic UniV3 range and x*y=k benchmark.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleSwapSlippageMetrics {
    pub trade_size_takt: f64,
    pub trade_notional_usd: f64,
    pub univ3_assumption_label: String,
    pub univ3_effective_price_usd: f64,
    pub univ3_post_spot_price_usd: f64,
    pub univ3_slippage_pct: f64,
    pub univ3_range_exhausted: bool,
    pub univ3_unfilled_takt: f64,
    pub univ3_depth_2pct_usd: f64,
    pub xyk_benchmark_label: String,
    pub xyk_effective_price_usd: f64,
    pub xyk_slippage_pct: f64,
}

/// Multi-day market depth & net-flow simulation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiquiditySimulationResult {
    pub pool_config: AssumedUniV3PoolConfig,
    pub initial_price_usd: f64,
    pub end_price_usd: f64,
    pub price_change_pct: f64,
    pub depth_2pct_usd: f64,
    pub slippage_10k_usd_sell_pct: f64,
    pub slippage_daily_sell_pct: f64,
    pub xyk_benchmark_daily_sell_slippage_pct: f64,
    pub total_miner_sell_takt: f64,
    pub total_buy_demand_usd: f64,
    pub net_usd_flow_per_day: f64,
    pub pool_range_exhausted: bool,
    pub days_to_range_exhaustion: Option<u64>,
    pub unfilled_sell_takt: f64,
}

/// Computes concentrated liquidity `L` from `initial_quote_depth_usd` in `[p_low, p_0]`.
fn compute_univ3_l(cfg: &AssumedUniV3PoolConfig) -> f64 {
    let sqrt_p0 = cfg.initial_price_usd.sqrt();
    let sqrt_pa = cfg.p_low_usd.sqrt();
    let denom = (sqrt_p0 - sqrt_pa).max(1e-12);
    cfg.initial_quote_depth_usd / denom
}

/// Evaluates a single TAKT -> USD sell order of `sell_takt` against a pool at `spot_price_usd`.
pub fn evaluate_single_sell_slippage(
    cfg: &AssumedUniV3PoolConfig,
    spot_price_usd: f64,
    sell_takt: f64,
) -> SingleSwapSlippageMetrics {
    let l = compute_univ3_l(cfg);
    let sqrt_p = spot_price_usd.clamp(cfg.p_low_usd, cfg.p_high_usd).sqrt();
    let sqrt_pa = cfg.p_low_usd.sqrt();

    let fee_mult = 1.0 - (cfg.fee_bps / 10_000.0);
    let dx_eff = (sell_takt * fee_mult).max(0.0);
    let trade_notional_usd = sell_takt * spot_price_usd;

    // UniV3 concentrated range math: dx = L * (1/sqrt(P_new) - 1/sqrt(P))
    let inv_sqrt_p = 1.0 / sqrt_p;
    let dx_max = (l * ((1.0 / sqrt_pa) - inv_sqrt_p)).max(0.0);

    let (univ3_post_spot_price_usd, dy_univ3, univ3_range_exhausted, univ3_unfilled_takt) =
        if sell_takt <= 0.0 {
            (spot_price_usd, 0.0, false, 0.0)
        } else if dx_eff <= dx_max {
            let new_inv_sqrt = inv_sqrt_p + (dx_eff / l);
            let new_sqrt_p = 1.0 / new_inv_sqrt;
            let dy = (l * (sqrt_p - new_sqrt_p)).max(0.0);
            (new_sqrt_p * new_sqrt_p, dy, false, 0.0)
        } else {
            let dy_max = (l * (sqrt_p - sqrt_pa)).max(0.0);
            let unfilled = (dx_eff - dx_max) / fee_mult;
            (cfg.p_low_usd, dy_max, true, unfilled)
        };

    let univ3_effective_price_usd = if sell_takt > 0.0 {
        dy_univ3 / sell_takt
    } else {
        spot_price_usd
    };
    let univ3_slippage_pct = if spot_price_usd > 0.0 && sell_takt > 0.0 {
        ((spot_price_usd - univ3_effective_price_usd) / spot_price_usd * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    // Quote depth within a 2% spot price drop
    let sqrt_p_minus_2pct = (spot_price_usd * 0.98).max(cfg.p_low_usd).sqrt();
    let univ3_depth_2pct_usd = (l * (sqrt_p - sqrt_p_minus_2pct)).max(0.0);

    // Separate constant-product x*y=k benchmark using the same initial quote depth y0
    let y0 = cfg.initial_quote_depth_usd.max(1e-9);
    let x0 = y0 / spot_price_usd.max(1e-12);
    let k = x0 * y0;
    let xyk_dy = if dx_eff > 0.0 {
        y0 - (k / (x0 + dx_eff))
    } else {
        0.0
    };
    let xyk_effective_price_usd = if sell_takt > 0.0 {
        xyk_dy / sell_takt
    } else {
        spot_price_usd
    };
    let xyk_slippage_pct = if spot_price_usd > 0.0 && sell_takt > 0.0 {
        ((spot_price_usd - xyk_effective_price_usd) / spot_price_usd * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    SingleSwapSlippageMetrics {
        trade_size_takt: sell_takt,
        trade_notional_usd,
        univ3_assumption_label: ASSUMED_SYNTHETIC_UNIV3_LABEL.to_string(),
        univ3_effective_price_usd,
        univ3_post_spot_price_usd,
        univ3_slippage_pct,
        univ3_range_exhausted,
        univ3_unfilled_takt,
        univ3_depth_2pct_usd,
        xyk_benchmark_label: CONSTANT_PRODUCT_BENCHMARK_LABEL.to_string(),
        xyk_effective_price_usd,
        xyk_slippage_pct,
    }
}

/// Simulates daily net sell pressure vs daily buy demand over `total_days` against the
/// synthetic UniV3 range `[p_low, p_high]`.
pub fn simulate_liquidity_horizon(
    cfg: &AssumedUniV3PoolConfig,
    total_days: u64,
    daily_liquid_emission_takt: f64,
    sell_pressure_pct: f64,
    daily_buy_demand_usd: f64,
) -> LiquiditySimulationResult {
    let l = compute_univ3_l(cfg);
    let sqrt_pa = cfg.p_low_usd.sqrt();
    let sqrt_pb = cfg.p_high_usd.sqrt();
    let mut sqrt_p = cfg.initial_price_usd.sqrt();

    let fee_mult = 1.0 - (cfg.fee_bps / 10_000.0);
    let daily_sell_takt = daily_liquid_emission_takt * (sell_pressure_pct / 100.0);

    let mut total_miner_sell_takt = 0.0;
    let mut total_buy_demand_usd = 0.0;
    let mut unfilled_sell_takt = 0.0;
    let mut days_to_range_exhaustion: Option<u64> = None;

    for day in 1..=total_days {
        total_miner_sell_takt += daily_sell_takt;
        total_buy_demand_usd += daily_buy_demand_usd;

        let spot = sqrt_p * sqrt_p;
        let sell_usd_at_spot = daily_sell_takt * spot;
        let net_usd = daily_buy_demand_usd - sell_usd_at_spot;

        if net_usd < 0.0 {
            // Net sell pressure: convert net USD excess back to TAKT sold into pool
            let net_sell_takt = (-net_usd) / spot.max(1e-12);
            let dx_eff = net_sell_takt * fee_mult;
            let inv_sqrt = 1.0 / sqrt_p;
            let dx_max = (l * ((1.0 / sqrt_pa) - inv_sqrt)).max(0.0);
            if dx_eff <= dx_max {
                sqrt_p = 1.0 / (inv_sqrt + dx_eff / l);
            } else {
                sqrt_p = sqrt_pa;
                unfilled_sell_takt += (dx_eff - dx_max) / fee_mult;
                if days_to_range_exhaustion.is_none() {
                    days_to_range_exhaustion = Some(day);
                }
            }
        } else if net_usd > 0.0 {
            // Net buy inflow pushes price upward inside [p_low, p_high]
            let dy_eff = net_usd * fee_mult;
            let dy_max = (l * (sqrt_pb - sqrt_p)).max(0.0);
            if dy_eff <= dy_max {
                sqrt_p += dy_eff / l;
            } else {
                sqrt_p = sqrt_pb;
            }
        }
    }

    let end_price_usd = sqrt_p * sqrt_p;
    let price_change_pct = if cfg.initial_price_usd > 0.0 {
        ((end_price_usd - cfg.initial_price_usd) / cfg.initial_price_usd) * 100.0
    } else {
        0.0
    };

    // Instantaneous depth & slippage metrics evaluated at initial pool state vs end state
    let initial_10k_sell_takt = 10_000.0 / cfg.initial_price_usd.max(1e-12);
    let slippage_10k =
        evaluate_single_sell_slippage(cfg, cfg.initial_price_usd, initial_10k_sell_takt);
    let slippage_daily = evaluate_single_sell_slippage(cfg, cfg.initial_price_usd, daily_sell_takt);
    let end_depth_2pct = (l * (sqrt_p - (end_price_usd * 0.98).max(cfg.p_low_usd).sqrt())).max(0.0);

    let net_usd_flow_per_day = daily_buy_demand_usd - (daily_sell_takt * end_price_usd);

    LiquiditySimulationResult {
        pool_config: cfg.clone(),
        initial_price_usd: cfg.initial_price_usd,
        end_price_usd,
        price_change_pct,
        depth_2pct_usd: end_depth_2pct,
        slippage_10k_usd_sell_pct: slippage_10k.univ3_slippage_pct,
        slippage_daily_sell_pct: slippage_daily.univ3_slippage_pct,
        xyk_benchmark_daily_sell_slippage_pct: slippage_daily.xyk_slippage_pct,
        total_miner_sell_takt,
        total_buy_demand_usd,
        net_usd_flow_per_day,
        pool_range_exhausted: days_to_range_exhaustion.is_some(),
        days_to_range_exhaustion,
        unfilled_sell_takt,
    }
}
