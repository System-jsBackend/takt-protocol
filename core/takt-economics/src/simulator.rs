//! Core simulation engine combining exact integer emission, cross-chain accounting,
//! concentration metrics, synthetic UniV3 liquidity stress, and failure classification.

use crate::accounting::EconomicSupplyLedger;
use crate::concentration::{evaluate_miner_concentration, ConcentrationMetrics};
use crate::error::{EconomicsError, Result};
use crate::liquidity::{simulate_liquidity_horizon, LiquiditySimulationResult};
use crate::models::{
    pulse_to_takt_f64, simulate_emission_horizon, verify_takt_core_constants,
    ConsensusConstantsSnapshot, EmissionModel, VestingCheckpoint, BLOCKS_PER_DAY,
};
use crate::scenarios::{
    Duration, FailureReason, ScenarioConfig, StressScenarioKind, HASH_CONCENTRATIONS_PCT,
    MINER_COUNTS, MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR, SELL_PRESSURES_PCT,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Full output for a single `(Model, Scenario, Duration)` simulation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    pub suite_group: String,
    pub model: EmissionModel,
    pub model_code: String,
    pub model_short: String,
    pub scenario_name: String,
    pub duration: Duration,
    pub duration_label: String,
    pub days: u64,
    pub blocks: u64,

    // Exact integer core accounting (in pulse)
    pub gross_emission_pulse: u128,
    pub unlocked_emission_pulse: u128,
    pub locked_vesting_pulse: u128,
    pub fee_burned_pulse: u128,
    pub miner_fees_pulse: u128,
    pub circulating_supply_pulse: u128,

    // Human-readable TAKT & annualization metrics
    pub end_block_reward_takt: f64,
    pub daily_gross_emission_takt: f64,
    pub daily_net_emission_takt: f64,
    pub daily_liquid_unlocked_takt: f64,
    pub annual_gross_emission_takt: f64,
    pub annual_net_emission_takt: f64,
    pub cumulative_gross_emission_takt: f64,
    pub cumulative_fee_burned_takt: f64,
    pub cumulative_net_emission_takt: f64,
    pub circulating_supply_takt: f64,
    pub locked_vesting_takt: f64,
    pub annual_inflation_pct: f64,
    pub early_miner_advantage_gross_ratio: f64,
    pub early_miner_advantage_liquid_ratio: f64,

    // Concentration & decentralization (strictly AddressRole::Miner)
    pub concentration: ConcentrationMetrics,

    // Security budget & sell pressure
    pub cumulative_miner_revenue_takt: f64,
    pub cumulative_miner_revenue_usd: f64,
    pub annualized_security_budget_takt: f64,
    pub annualized_security_budget_usd: f64,
    pub daily_sell_pressure_takt: f64,
    pub daily_sell_pressure_usd: f64,
    pub sell_pressure_pct: f64,

    // Synthetic UniV3 & x*y=k benchmark liquidity
    pub liquidity: LiquiditySimulationResult,

    // Failure flags
    pub failed: bool,
    pub failure_reasons: Vec<FailureReason>,
}

/// Model-level emission & vesting timeline row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelTimelineRow {
    pub model: EmissionModel,
    pub model_code: String,
    pub duration_label: String,
    pub days: u64,
    pub blocks: u64,
    pub end_block_reward_takt: f64,
    pub daily_gross_emission_takt: f64,
    pub annual_gross_emission_takt: f64,
    pub cumulative_gross_emission_takt: f64,
    pub cumulative_unlocked_takt: f64,
    pub locked_vesting_takt: f64,
    pub unlocked_pct: f64,
    pub annual_inflation_pct: f64,
}

/// Model-level aggregated evaluation across all stress & grid runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelSummary {
    pub model: EmissionModel,
    pub model_code: String,
    pub model_short: String,
    pub total_runs: usize,
    pub passed_runs: usize,
    pub failed_runs: usize,
    pub pass_rate_pct: f64,
    pub baseline_1y_circulating_takt: f64,
    pub baseline_20y_circulating_takt: f64,
    pub baseline_1y_inflation_pct: f64,
    pub baseline_20y_inflation_pct: f64,
    pub baseline_1y_security_budget_usd: f64,
    pub low_fee_20y_security_budget_usd: f64,
    pub baseline_1y_daily_sell_takt: f64,
    pub low_liq_1y_slippage_daily_pct: f64,
    pub zero_buy_100sell_1y_exhausted: bool,
    pub early_miner_advantage_gross_ratio: f64,
    pub early_miner_advantage_liquid_ratio: f64,
    pub failure_breakdown: BTreeMap<String, usize>,
    pub disadvantages: Vec<String>,
    pub composite_score: f64,
}

/// Complete Phase 8 simulation suite exported to `economics-results.json` and reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullSimulationSuite {
    pub consensus_constants: ConsensusConstantsSnapshot,
    pub assumptions_disclosure: Vec<String>,
    pub model_timelines: Vec<ModelTimelineRow>,
    pub vesting_schedules: BTreeMap<String, Vec<VestingCheckpoint>>,
    pub stress_scenarios: Vec<SimulationResult>,
    pub parameter_grid_1y: Vec<SimulationResult>,
    pub model_summaries: Vec<ModelSummary>,
    pub recommended_model: EmissionModel,
    pub recommendation_rationale: Vec<String>,
}

/// Runs a single scenario simulation deterministically.
pub fn run_simulation(suite_group: &str, cfg: &ScenarioConfig) -> Result<SimulationResult> {
    if cfg.miner_count == 0 {
        return Err(EconomicsError::InvalidParameter(
            "miner_count must be >= 1".to_string(),
        ));
    }
    if !(0.0..=100.0).contains(&cfg.sell_pressure_pct) {
        return Err(EconomicsError::InvalidParameter(format!(
            "sell_pressure_pct must be in [0, 100], got {}",
            cfg.sell_pressure_pct
        )));
    }

    let params = cfg.model.params();
    let days = cfg.duration.days();
    let blocks = cfg.duration.blocks();

    let emission = simulate_emission_horizon(&params, days, cfg.tx_fees_per_block_pulse);

    // Verify strict ledger conservation & zero wTAKT double-counting invariant
    let ledger = EconomicSupplyLedger::from_emission(
        emission.gross_emission_pulse,
        emission.unlocked_emission_pulse,
        emission.locked_vesting_pulse,
        emission.fee_burned_pulse,
    )?;
    ledger.verify_invariants()?;

    let end_block_reward_takt = pulse_to_takt_f64(emission.end_block_reward_pulse);
    let daily_gross_emission_takt = pulse_to_takt_f64(emission.end_daily_gross_emission_pulse);
    let daily_fee_burned_takt = pulse_to_takt_f64(emission.end_daily_fee_burned_pulse);
    let daily_net_emission_takt = daily_gross_emission_takt - daily_fee_burned_takt;
    let daily_liquid_unlocked_takt = pulse_to_takt_f64(emission.end_daily_unlocked_emission_pulse);

    let annual_gross_emission_takt = daily_gross_emission_takt * 365.0;
    let annual_net_emission_takt = daily_net_emission_takt * 365.0;

    let cumulative_gross_emission_takt = pulse_to_takt_f64(emission.gross_emission_pulse);
    let cumulative_fee_burned_takt = pulse_to_takt_f64(emission.fee_burned_pulse);
    let cumulative_net_emission_takt =
        (emission.net_supply_delta_pulse as f64) / (takt_core::constants::PULSE_PER_TAKT as f64);
    let circulating_supply_takt = pulse_to_takt_f64(ledger.effective_economic_circulating_pulse());
    let locked_vesting_takt = pulse_to_takt_f64(ledger.l1_vesting_locked_pulse);

    let annual_inflation_pct = if circulating_supply_takt > 0.0 {
        (annual_net_emission_takt / circulating_supply_takt) * 100.0
    } else {
        0.0
    };

    let (imm0, _) = params.split_reward_vesting(params.initial_reward_pulse);
    let tail_f = pulse_to_takt_f64(params.tail_emission_pulse).max(1e-12);
    let early_miner_advantage_gross_ratio = pulse_to_takt_f64(params.initial_reward_pulse) / tail_f;
    let early_miner_advantage_liquid_ratio = pulse_to_takt_f64(imm0) / tail_f;

    let concentration = evaluate_miner_concentration(cfg.miner_count, cfg.hash_concentration_pct);

    // Run liquidity stress simulation over the horizon using liquid unlocked supply stream
    let liquidity = simulate_liquidity_horizon(
        &cfg.pool,
        days,
        daily_liquid_unlocked_takt,
        cfg.sell_pressure_pct,
        cfg.daily_buy_demand_usd,
    );

    let cumulative_miner_revenue_pulse = emission.gross_emission_pulse + emission.miner_fees_pulse;
    let cumulative_miner_revenue_takt = pulse_to_takt_f64(cumulative_miner_revenue_pulse);
    // Value cumulative miner revenue at average of initial and end price; security budget at end spot price
    let avg_price = (liquidity.initial_price_usd + liquidity.end_price_usd) * 0.5;
    let cumulative_miner_revenue_usd = cumulative_miner_revenue_takt * avg_price;

    let end_daily_miner_fees_takt = pulse_to_takt_f64(emission.end_daily_miner_fees_pulse);
    let end_daily_security_budget_takt = daily_gross_emission_takt + end_daily_miner_fees_takt;
    let annualized_security_budget_takt = end_daily_security_budget_takt * 365.0;
    let annualized_security_budget_usd = annualized_security_budget_takt * liquidity.end_price_usd;

    let daily_sell_pressure_takt = daily_liquid_unlocked_takt * (cfg.sell_pressure_pct / 100.0);
    let daily_sell_pressure_usd = daily_sell_pressure_takt * liquidity.end_price_usd;

    // Detect failure modes
    let mut failure_reasons = Vec::new();
    if liquidity.pool_range_exhausted || liquidity.price_change_pct <= -50.0 {
        failure_reasons.push(FailureReason::LiquidityExhaustionAndPriceCollapse);
    }
    if concentration.majority_capture_risk {
        failure_reasons.push(FailureReason::CentralizationCaptureRisk);
    }
    if annualized_security_budget_usd < MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR {
        failure_reasons.push(FailureReason::InsufficientSecurityBudget);
    }
    if liquidity.slippage_daily_sell_pct >= 10.0 || liquidity.slippage_10k_usd_sell_pct >= 15.0 {
        failure_reasons.push(FailureReason::SevereSlippageRisk);
    }
    // Whale accumulation overhang: top miner holds >= 25% of supply & hoards (<= 10% sell) with > 10x gross advantage
    if concentration.effective_top_share_pct >= 25.0
        && cfg.sell_pressure_pct <= 10.0
        && (cumulative_gross_emission_takt
            * (concentration.effective_top_share_pct / 100.0)
            * liquidity.end_price_usd)
            > liquidity.depth_2pct_usd * 5.0
    {
        failure_reasons.push(FailureReason::WhaleAccumulationOverhang);
    }

    let failed = !failure_reasons.is_empty();

    Ok(SimulationResult {
        suite_group: suite_group.to_string(),
        model: cfg.model,
        model_code: cfg.model.code().to_string(),
        model_short: cfg.model.short_name().to_string(),
        scenario_name: cfg.name.clone(),
        duration: cfg.duration,
        duration_label: cfg.duration.label().to_string(),
        days,
        blocks,
        gross_emission_pulse: emission.gross_emission_pulse,
        unlocked_emission_pulse: emission.unlocked_emission_pulse,
        locked_vesting_pulse: emission.locked_vesting_pulse,
        fee_burned_pulse: emission.fee_burned_pulse,
        miner_fees_pulse: emission.miner_fees_pulse,
        circulating_supply_pulse: ledger.effective_economic_circulating_pulse(),
        end_block_reward_takt,
        daily_gross_emission_takt,
        daily_net_emission_takt,
        daily_liquid_unlocked_takt,
        annual_gross_emission_takt,
        annual_net_emission_takt,
        cumulative_gross_emission_takt,
        cumulative_fee_burned_takt,
        cumulative_net_emission_takt,
        circulating_supply_takt,
        locked_vesting_takt,
        annual_inflation_pct,
        early_miner_advantage_gross_ratio,
        early_miner_advantage_liquid_ratio,
        concentration,
        cumulative_miner_revenue_takt,
        cumulative_miner_revenue_usd,
        annualized_security_budget_takt,
        annualized_security_budget_usd,
        daily_sell_pressure_takt,
        daily_sell_pressure_usd,
        sell_pressure_pct: cfg.sell_pressure_pct,
        liquidity,
        failed,
        failure_reasons,
    })
}

/// Runs the complete Phase 8 simulation matrix across all models, durations, stress scenarios,
/// and miner/concentration/sell-pressure parameter sweeps.
pub fn run_full_simulation_suite() -> Result<FullSimulationSuite> {
    let consensus_constants = verify_takt_core_constants()?;

    let assumptions_disclosure = vec![
        "Live L1 consensus rules in takt-core are untouched; Models B..F exist strictly inside takt-economics.".to_string(),
        "Uniswap V3 concentrated tick range [p_low, p_high] and initial quote depths ($10k / $150k / $500k at $0.50 reference price) are ASSUMED/SYNTHETIC (no live tick snapshot in repo).".to_string(),
        "Constant-product x*y=k slippage is reported as a separate reference benchmark and is NEVER presented as exact Uniswap V3.".to_string(),
        "Cross-chain wTAKT supply on Base is backed 1:1 by locked L1 BridgeVault reserve and is NEVER double-counted in circulating supply.".to_string(),
        "Miner concentration (Gini, HHI, Nakamoto) excludes Pool, TreasuryVault, Exchange, and BridgeVault addresses; wallet addresses are not equated to human identities.".to_string(),
    ];

    let mut model_timelines = Vec::new();
    let mut vesting_schedules = BTreeMap::new();
    let mut stress_scenarios = Vec::new();
    let mut parameter_grid_1y = Vec::new();

    for model in EmissionModel::ALL {
        let mut checkpoints = Vec::new();

        for dur in Duration::ALL {
            let baseline_cfg = StressScenarioKind::BaselineBalanced.into_config(model, dur);
            let res = run_simulation("timeline_baseline", &baseline_cfg)?;
            let unlocked_pct = if res.gross_emission_pulse > 0 {
                (res.unlocked_emission_pulse as f64 / res.gross_emission_pulse as f64) * 100.0
            } else {
                100.0
            };

            model_timelines.push(ModelTimelineRow {
                model,
                model_code: model.code().to_string(),
                duration_label: dur.label().to_string(),
                days: dur.days(),
                blocks: dur.blocks(),
                end_block_reward_takt: res.end_block_reward_takt,
                daily_gross_emission_takt: res.daily_gross_emission_takt,
                annual_gross_emission_takt: res.annual_gross_emission_takt,
                cumulative_gross_emission_takt: res.cumulative_gross_emission_takt,
                cumulative_unlocked_takt: pulse_to_takt_f64(res.unlocked_emission_pulse),
                locked_vesting_takt: res.locked_vesting_takt,
                unlocked_pct,
                annual_inflation_pct: res.annual_inflation_pct,
            });

            checkpoints.push(VestingCheckpoint {
                label: dur.label().to_string(),
                days: dur.days(),
                blocks: dur.blocks(),
                cumulative_gross_emission_pulse: res.gross_emission_pulse,
                cumulative_unlocked_emission_pulse: res.unlocked_emission_pulse,
                locked_vesting_pulse: res.locked_vesting_pulse,
                unlocked_pct,
            });
        }
        vesting_schedules.insert(model.code().to_string(), checkpoints);

        // Named stress scenarios across all 8 durations
        for scenario_kind in StressScenarioKind::ALL {
            for dur in Duration::ALL {
                let cfg = scenario_kind.into_config(model, dur);
                stress_scenarios.push(run_simulation("stress_scenario", &cfg)?);
            }
        }

        // Full parameter sweep at 1y: 5 miner counts x 5 hash concentrations x 4 sell pressures = 100 runs/model
        for &miners in &MINER_COUNTS {
            for &conc in &HASH_CONCENTRATIONS_PCT {
                for &sell in &SELL_PRESSURES_PCT {
                    let mut cfg =
                        StressScenarioKind::BaselineBalanced.into_config(model, Duration::Y1);
                    cfg.name = format!("grid_m{miners}_c{conc}_s{sell}");
                    cfg.miner_count = miners;
                    cfg.hash_concentration_pct = conc;
                    cfg.sell_pressure_pct = sell;
                    parameter_grid_1y.push(run_simulation("parameter_grid_1y", &cfg)?);
                }
            }
        }
    }

    // Aggregate per-model summaries & compute recommendation score
    let mut model_summaries = Vec::new();
    for model in EmissionModel::ALL {
        let model_runs: Vec<&SimulationResult> = stress_scenarios
            .iter()
            .chain(parameter_grid_1y.iter())
            .filter(|r| r.model == model)
            .collect();
        let total_runs = model_runs.len();
        let failed_runs = model_runs.iter().filter(|r| r.failed).count();
        let passed_runs = total_runs - failed_runs;
        let pass_rate_pct = (passed_runs as f64 / total_runs.max(1) as f64) * 100.0;

        let mut failure_breakdown: BTreeMap<String, usize> = BTreeMap::new();
        for r in &model_runs {
            for reason in &r.failure_reasons {
                *failure_breakdown
                    .entry(reason.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }

        let find_stress = |kind: StressScenarioKind, dur: Duration| -> Option<&SimulationResult> {
            stress_scenarios
                .iter()
                .find(|r| r.model == model && r.scenario_name == kind.label() && r.duration == dur)
        };

        let base_1y =
            find_stress(StressScenarioKind::BaselineBalanced, Duration::Y1).ok_or_else(|| {
                EconomicsError::AccountingInvariantViolation("missing 1y baseline".into())
            })?;
        let base_20y = find_stress(StressScenarioKind::BaselineBalanced, Duration::Y20)
            .ok_or_else(|| {
                EconomicsError::AccountingInvariantViolation("missing 20y baseline".into())
            })?;
        let low_fee_20y = find_stress(StressScenarioKind::LowFeeRevenue, Duration::Y20)
            .ok_or_else(|| {
                EconomicsError::AccountingInvariantViolation("missing 20y low_fee".into())
            })?;
        let low_liq_1y = find_stress(StressScenarioKind::ProlongedLowLiquidity, Duration::Y1)
            .ok_or_else(|| {
                EconomicsError::AccountingInvariantViolation("missing 1y low_liq".into())
            })?;
        let zero_buy_1y = find_stress(StressScenarioKind::ZeroNewBuyDemand100Sell, Duration::Y1)
            .ok_or_else(|| {
                EconomicsError::AccountingInvariantViolation("missing 1y zero_buy".into())
            })?;

        // Composite score (0..100) balancing stress pass-rate, security viability, low early overhang, and controlled slippage
        let security_bonus = if low_fee_20y.annualized_security_budget_usd
            >= MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR
        {
            20.0
        } else {
            (low_fee_20y.annualized_security_budget_usd / MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR)
                * 20.0
        };
        let overhang_penalty = (base_1y.early_miner_advantage_liquid_ratio - 5.0).max(0.0) * 0.8;
        let slippage_penalty = (low_liq_1y.liquidity.slippage_daily_sell_pct * 0.4).min(20.0);
        let inflation_bonus = if base_20y.annual_inflation_pct <= 2.5 {
            10.0
        } else {
            (10.0 - (base_20y.annual_inflation_pct - 2.5) * 2.0).max(0.0)
        };
        let composite_score = (pass_rate_pct * 0.70 + security_bonus + inflation_bonus
            - overhang_penalty
            - slippage_penalty)
            .clamp(0.0, 100.0);

        model_summaries.push(ModelSummary {
            model,
            model_code: model.code().to_string(),
            model_short: model.short_name().to_string(),
            total_runs,
            passed_runs,
            failed_runs,
            pass_rate_pct,
            baseline_1y_circulating_takt: base_1y.circulating_supply_takt,
            baseline_20y_circulating_takt: base_20y.circulating_supply_takt,
            baseline_1y_inflation_pct: base_1y.annual_inflation_pct,
            baseline_20y_inflation_pct: base_20y.annual_inflation_pct,
            baseline_1y_security_budget_usd: base_1y.annualized_security_budget_usd,
            low_fee_20y_security_budget_usd: low_fee_20y.annualized_security_budget_usd,
            baseline_1y_daily_sell_takt: base_1y.daily_sell_pressure_takt,
            low_liq_1y_slippage_daily_pct: low_liq_1y.liquidity.slippage_daily_sell_pct,
            zero_buy_100sell_1y_exhausted: zero_buy_1y.liquidity.pool_range_exhausted,
            early_miner_advantage_gross_ratio: base_1y.early_miner_advantage_gross_ratio,
            early_miner_advantage_liquid_ratio: base_1y.early_miner_advantage_liquid_ratio,
            failure_breakdown,
            disadvantages: model
                .disadvantages()
                .into_iter()
                .map(str::to_string)
                .collect(),
            composite_score,
        });
    }

    let recommended_model = model_summaries
        .iter()
        .max_by(|a, b| a.composite_score.total_cmp(&b.composite_score))
        .map(|s| s.model)
        .unwrap_or(EmissionModel::ModelF);

    let recommendation_rationale = vec![
        format!(
            "{} achieves the highest composite score across 180 simulated stress/grid runs per model.",
            recommended_model.code()
        ),
        "Combines 4x lower initial block subsidy than Model A (2 TAKT vs 8 TAKT) with 35% immediate / 65% 90-day linear vesting, reducing Day-1 immediate sell overhang by 11.4x (0.70 TAKT/block vs 8.0 TAKT/block).".to_string(),
        "Smooth daily exponential decay (2-year half-life) eliminates abrupt 4-year halving cliff shocks while converging to a sustainable 0.10 TAKT/block perpetual tail (157,680 TAKT/yr, maintaining >$78k/yr baseline PoW security at $0.50 even under near-zero fee revenue).".to_string(),
        "Avoids Model D's fatal security budget collapse (<$8k/yr at Year 1 and <$400/yr at Year 20 without high fees) and Model A's heavy early liquidity exhaustion.".to_string(),
    ];

    Ok(FullSimulationSuite {
        consensus_constants,
        assumptions_disclosure,
        model_timelines,
        vesting_schedules,
        stress_scenarios,
        parameter_grid_1y,
        model_summaries,
        recommended_model,
        recommendation_rationale,
    })
}

/// Formats all `stress_scenarios` and `parameter_grid_1y` rows as RFC-4180 CSV.
pub fn suite_to_csv(suite: &FullSimulationSuite) -> String {
    let mut out = String::from(
        "suite_group,model,scenario_name,duration,days,blocks,miner_count,requested_top_share_pct,effective_top_share_pct,gini,hhi,nakamoto,sell_pressure_pct,daily_buy_demand_usd,end_block_reward_takt,daily_gross_emission_takt,daily_net_emission_takt,daily_liquid_unlocked_takt,cumulative_gross_takt,cumulative_burned_takt,circulating_supply_takt,locked_vesting_takt,annual_inflation_pct,early_advantage_gross,early_advantage_liquid,annualized_security_budget_usd,daily_sell_pressure_takt,daily_sell_pressure_usd,initial_price_usd,end_price_usd,price_change_pct,depth_2pct_usd,univ3_slippage_10k_pct,univ3_slippage_daily_sell_pct,xyk_benchmark_daily_sell_pct,pool_range_exhausted,failed,failure_reasons\n",
    );

    for r in suite
        .stress_scenarios
        .iter()
        .chain(suite.parameter_grid_1y.iter())
    {
        let reasons = if r.failure_reasons.is_empty() {
            "NONE".to_string()
        } else {
            r.failure_reasons
                .iter()
                .map(|f| f.as_str())
                .collect::<Vec<_>>()
                .join("|")
        };
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{:.2},{:.2},{:.4},{:.2},{},{:.2},{:.2},{:.6},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.2},{:.2},{:.2},{:.4},{:.2},{:.4},{:.4},{:.2},{:.2},{:.4},{:.4},{:.4},{},{},{}\n",
            r.suite_group,
            r.model_short,
            r.scenario_name,
            r.duration_label,
            r.days,
            r.blocks,
            r.concentration.miner_count,
            r.concentration.requested_top_share_pct,
            r.concentration.effective_top_share_pct,
            r.concentration.gini_coefficient,
            r.concentration.hhi,
            r.concentration.nakamoto_coefficient,
            r.sell_pressure_pct,
            r.liquidity.total_buy_demand_usd / (r.days.max(1) as f64),
            r.end_block_reward_takt,
            r.daily_gross_emission_takt,
            r.daily_net_emission_takt,
            r.daily_liquid_unlocked_takt,
            r.cumulative_gross_emission_takt,
            r.cumulative_fee_burned_takt,
            r.circulating_supply_takt,
            r.locked_vesting_takt,
            r.annual_inflation_pct,
            r.early_miner_advantage_gross_ratio,
            r.early_miner_advantage_liquid_ratio,
            r.annualized_security_budget_usd,
            r.daily_sell_pressure_takt,
            r.daily_sell_pressure_usd,
            r.liquidity.initial_price_usd,
            r.liquidity.end_price_usd,
            r.liquidity.price_change_pct,
            r.liquidity.depth_2pct_usd,
            r.liquidity.slippage_10k_usd_sell_pct,
            r.liquidity.slippage_daily_sell_pct,
            r.liquidity.xyk_benchmark_daily_sell_slippage_pct,
            r.liquidity.pool_range_exhausted,
            r.failed,
            reasons,
        ));
    }
    out
}

/// Ensures baseline `BLOCKS_PER_DAY` constant is consistent with 20s block time.
pub fn expected_blocks_for_days(days: u64) -> u64 {
    days * BLOCKS_PER_DAY
}
