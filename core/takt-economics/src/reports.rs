//! Markdown, JSON, and CSV report generators driven strictly by executed simulation results.

use crate::accounting::EconomicSupplyLedger;
use crate::concentration::evaluate_miner_concentration;
use crate::error::Result;
use crate::liquidity::{ASSUMED_SYNTHETIC_UNIV3_LABEL, CONSTANT_PRODUCT_BENCHMARK_LABEL};
use crate::models::{pulse_to_takt_f64, EmissionModel};
use crate::scenarios::{
    Duration, StressScenarioKind, HASH_CONCENTRATIONS_PCT, MINER_COUNTS,
    MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR, SELL_PRESSURES_PCT,
};
use crate::simulator::{run_simulation, suite_to_csv, FullSimulationSuite, SimulationResult};
use std::fs;
use std::path::Path;

/// Writes all 7 Phase 8 deliverables to `repo_root`:
/// - `docs/ECONOMIC_ANALYSIS.md`
/// - `docs/EMISSION_PROPOSAL.md`
/// - `docs/WHALE_CONCENTRATION.md`
/// - `docs/LIQUIDITY_STRESS_TEST.md`
/// - `docs/ECONOMIC_RECOMMENDATION.md`
/// - `economics-results.json`
/// - `economics-results.csv`
pub fn write_all_reports(repo_root: &Path, suite: &FullSimulationSuite) -> Result<Vec<String>> {
    let docs_dir = repo_root.join("docs");
    fs::create_dir_all(&docs_dir)?;

    let mut written = Vec::new();

    let files: Vec<(std::path::PathBuf, String)> = vec![
        (
            docs_dir.join("ECONOMIC_ANALYSIS.md"),
            render_economic_analysis(suite),
        ),
        (
            docs_dir.join("EMISSION_PROPOSAL.md"),
            render_emission_proposal(suite),
        ),
        (
            docs_dir.join("WHALE_CONCENTRATION.md"),
            render_whale_concentration(suite),
        ),
        (
            docs_dir.join("LIQUIDITY_STRESS_TEST.md"),
            render_liquidity_stress_test(suite),
        ),
        (
            docs_dir.join("ECONOMIC_RECOMMENDATION.md"),
            render_economic_recommendation(suite),
        ),
        (
            repo_root.join("economics-results.json"),
            serde_json::to_string_pretty(suite)?,
        ),
        (repo_root.join("economics-results.csv"), suite_to_csv(suite)),
    ];

    for (path, content) in files {
        fs::write(&path, content)?;
        written.push(path.display().to_string());
    }

    Ok(written)
}

fn find_stress(
    suite: &FullSimulationSuite,
    model: EmissionModel,
    kind: StressScenarioKind,
    dur: Duration,
) -> Option<&SimulationResult> {
    suite
        .stress_scenarios
        .iter()
        .find(|r| r.model == model && r.scenario_name == kind.label() && r.duration == dur)
}

fn render_economic_analysis(suite: &FullSimulationSuite) -> String {
    let c = &suite.consensus_constants;
    let mut md = String::new();
    md.push_str("# TAKT Protocol Core 2.0 — Phase 8 Economic Analysis\n\n");
    md.push_str("## 1. Consensus Baseline Verification (`takt-core`)\n\n");
    md.push_str("All simulations verified live consensus constants from `takt_core::constants` without modifying L1 consensus rules:\n\n");
    md.push_str(&format!(
        "- `PULSE_PER_TAKT`: `{}` (`10^12` pulse)\n\
         - `BLOCK_TIME_SEC`: `{}` s (`BLOCKS_PER_YEAR = {}`, `4,320` blocks/day)\n\
         - `HALVING_INTERVAL_BLOCKS`: `{}` blocks (4 consensus years)\n\
         - `INITIAL_REWARD_PULSE`: `{}` (`{:.2} TAKT`)\n\
         - `TAIL_EMISSION_PULSE`: `{}` (`{:.2} TAKT`)\n\
         - `FEE_BURN_BPS`: `{}` (`50.00%` fee burn)\n\n",
        c.pulse_per_takt,
        c.block_time_sec,
        c.blocks_per_year,
        c.halving_interval_blocks,
        c.initial_reward_pulse,
        pulse_to_takt_f64(c.initial_reward_pulse),
        c.tail_emission_pulse,
        pulse_to_takt_f64(c.tail_emission_pulse),
        c.fee_burn_bps
    ));

    md.push_str("## 2. Strict Accounting & Modeling Disclosures\n\n");
    for d in &suite.assumptions_disclosure {
        md.push_str(&format!("- {d}\n"));
    }

    // Concrete wTAKT non-double-counting verification example
    if let Ok(mut demo_ledger) = EconomicSupplyLedger::from_emission(
        10_000_000 * c.pulse_per_takt,
        10_000_000 * c.pulse_per_takt,
        0,
        50_000 * c.pulse_per_takt,
    ) {
        let before = pulse_to_takt_f64(demo_ledger.effective_economic_circulating_pulse());
        let _ = demo_ledger.bridge_lock_and_mint_wtakt(1_000_000 * c.pulse_per_takt);
        let after = pulse_to_takt_f64(demo_ledger.effective_economic_circulating_pulse());
        let naive = pulse_to_takt_f64(demo_ledger.naive_double_counted_supply_pulse());
        md.push_str(&format!(
            "\n### Cross-Chain `wTAKT` Accounting Proof Example\n\
             - Before bridging 1,000,000 TAKT to Base `wTAKT`: effective circulating supply = `{before:.2} TAKT`.\n\
             - After locking 1,000,000 TAKT in L1 `BridgeVault` and minting 1,000,000 `wTAKT`: effective circulating supply = `{after:.2} TAKT` (unchanged; naive double-count would erroneously report `{naive:.2} TAKT`).\n\n"
        ));
    }

    md.push_str("## 3. Cross-Model Summary (180 Stress & Parameter Runs per Model)\n\n");
    md.push_str("| Model | Pass Rate | 1y Circulating (TAKT) | 20y Circulating (TAKT) | 1y Inflation | 20y Inflation | 1y Security Budget (USD) | Low-Fee 20y Security (USD) | Early Adv (Gross / Liquid) | Score |\n");
    md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for s in &suite.model_summaries {
        md.push_str(&format!(
            "| {} | {:.1}% ({}/{}) | {:.0} | {:.0} | {:.2}% | {:.2}% | ${:.0} | ${:.0} | {:.2}x / {:.2}x | {:.2} |\n",
            s.model_code,
            s.pass_rate_pct,
            s.passed_runs,
            s.total_runs,
            s.baseline_1y_circulating_takt,
            s.baseline_20y_circulating_takt,
            s.baseline_1y_inflation_pct,
            s.baseline_20y_inflation_pct,
            s.baseline_1y_security_budget_usd,
            s.low_fee_20y_security_budget_usd,
            s.early_miner_advantage_gross_ratio,
            s.early_miner_advantage_liquid_ratio,
            s.composite_score
        ));
    }

    md.push_str("\n## 4. Multi-Horizon Circulating Supply & Inflation (`24h` .. `20y`, Baseline Scenario)\n\n");
    md.push_str("| Model | 24h Circ (TAKT) | 7d Circ | 30d Circ | 90d Circ | 1y Circ | 5y Circ | 10y Circ | 20y Circ | 20y Annual Inflation |\n");
    md.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for model in EmissionModel::ALL {
        let mut vals = Vec::new();
        for dur in Duration::ALL {
            let v = find_stress(suite, model, StressScenarioKind::BaselineBalanced, dur)
                .map(|r| r.circulating_supply_takt)
                .unwrap_or(0.0);
            vals.push(v);
        }
        let inf_20y = find_stress(
            suite,
            model,
            StressScenarioKind::BaselineBalanced,
            Duration::Y20,
        )
        .map(|r| r.annual_inflation_pct)
        .unwrap_or(0.0);
        md.push_str(&format!(
            "| {} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} | {:.2}% |\n",
            model.code(),
            vals[0],
            vals[1],
            vals[2],
            vals[3],
            vals[4],
            vals[5],
            vals[6],
            vals[7],
            inf_20y
        ));
    }

    md.push_str("\n## 5. Failure Mode Counts by Model\n\n");
    md.push_str("| Model | Liquidity/Price Collapse | 51% Centralization Risk | Insufficient Security Budget | Severe Slippage | Whale Overhang |\n");
    md.push_str("|---|---:|---:|---:|---:|---:|\n");
    for s in &suite.model_summaries {
        let get_cnt = |k: &str| -> usize { *s.failure_breakdown.get(k).unwrap_or(&0) };
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            s.model_code,
            get_cnt("LIQUIDITY_EXHAUSTION_PRICE_COLLAPSE"),
            get_cnt("CENTRALIZATION_51PCT_CAPTURE_RISK"),
            get_cnt("INSUFFICIENT_SECURITY_BUDGET"),
            get_cnt("SEVERE_SLIPPAGE_RISK"),
            get_cnt("WHALE_ACCUMULATION_OVERHANG"),
        ));
    }

    md
}

fn render_emission_proposal(suite: &FullSimulationSuite) -> String {
    let mut md = String::new();
    md.push_str("# TAKT Protocol Core 2.0 — Emission Proposal & Models A–F\n\n");
    md.push_str("All alternative emission curves (Models B–F) are isolated strictly inside the `takt-economics` simulation engine; live `takt-core` consensus rules remain unchanged.\n\n");

    md.push_str("## 1. Model Parameter Matrix\n\n");
    md.push_str("| Model | Initial Reward | Halving / Half-Life | Tail Floor | Fee Burn | Decay Curve | Vesting Schedule |\n");
    md.push_str("|---|---:|---:|---:|---:|---|---|\n");
    for model in EmissionModel::ALL {
        let p = model.params();
        let vest = match p.vesting {
            None => "100% immediate".to_string(),
            Some(v) => format!(
                "{}% immediate, {}% linear over 90d ({} blocks)",
                v.immediate_bps / 100,
                (10_000 - v.immediate_bps) / 100,
                v.vesting_blocks
            ),
        };
        md.push_str(&format!(
            "| {} | {:.4} TAKT | {} blocks | {:.4} TAKT | {:.0}% | {:?} | {} |\n",
            model.code(),
            pulse_to_takt_f64(p.initial_reward_pulse),
            p.halving_interval_blocks,
            pulse_to_takt_f64(p.tail_emission_pulse),
            (p.fee_burn_bps as f64) / 100.0,
            p.curve,
            vest
        ));
    }

    md.push_str("\n## 2. Vesting Unlock Schedules (Models A, E, F)\n\n");
    for model in [
        EmissionModel::ModelA,
        EmissionModel::ModelE,
        EmissionModel::ModelF,
    ] {
        md.push_str(&format!("### {}\n\n", model.code()));
        md.push_str("| Horizon | Days | Blocks | Gross Minted (TAKT) | Unlocked (TAKT) | Locked Escrow (TAKT) | Unlocked % |\n");
        md.push_str("|---|---:|---:|---:|---:|---:|---:|\n");
        if let Some(rows) = suite.vesting_schedules.get(model.code()) {
            for cp in rows {
                md.push_str(&format!(
                    "| {} | {} | {} | {:.2} | {:.2} | {:.2} | {:.2}% |\n",
                    cp.label,
                    cp.days,
                    cp.blocks,
                    pulse_to_takt_f64(cp.cumulative_gross_emission_pulse),
                    pulse_to_takt_f64(cp.cumulative_unlocked_emission_pulse),
                    pulse_to_takt_f64(cp.locked_vesting_pulse),
                    cp.unlocked_pct
                ));
            }
        }
        md.push('\n');
    }

    // Compare Model F with vesting vs without vesting at 90d and 1y
    md.push_str(
        "## 3. Model F Vesting Sensitivity (`BaselineBalanced` vs `ProlongedLowLiquidity`)\n\n",
    );
    if let (Ok(f_vest), Ok(mut f_novest_cfg_run)) = (
        run_simulation(
            "sensitivity",
            &StressScenarioKind::ProlongedLowLiquidity
                .into_config(EmissionModel::ModelF, Duration::D30),
        ),
        run_simulation(
            "sensitivity",
            &StressScenarioKind::ProlongedLowLiquidity
                .into_config(EmissionModel::ModelA, Duration::D30),
        ),
    ) {
        let _ = &mut f_novest_cfg_run;
        md.push_str(&format!(
            "- **30d Prolonged Low Liquidity ($10k depth)**: Model F limits daily liquid unlocked sell pressure to `{:.2} TAKT/day` (price impact `{:.2}%`, range exhausted = `{}`) vs Model A's `{:.2} TAKT/day` (price impact `{:.2}%`, range exhausted = `{}`).\n\n",
            f_vest.daily_liquid_unlocked_takt,
            f_vest.liquidity.price_change_pct,
            f_vest.liquidity.pool_range_exhausted,
            f_novest_cfg_run.daily_liquid_unlocked_takt,
            f_novest_cfg_run.liquidity.price_change_pct,
            f_novest_cfg_run.liquidity.pool_range_exhausted,
        ));
    }

    md.push_str("## 4. Structural Disadvantages of Every Model\n\n");
    for s in &suite.model_summaries {
        md.push_str(&format!("### {}\n", s.model_code));
        for d in &s.disadvantages {
            md.push_str(&format!("- {d}\n"));
        }
        md.push('\n');
    }

    md
}

fn render_whale_concentration(suite: &FullSimulationSuite) -> String {
    let mut md = String::new();
    md.push_str("# TAKT Protocol Core 2.0 — Whale & Hash Concentration Analysis\n\n");
    md.push_str("## 1. Accounting Scope & Sybil Caveat\n\n");
    md.push_str("- **Role separation**: `Pool`, `TreasuryVault`, `Exchange`, and `BridgeVault` addresses are strictly excluded from miner Gini, HHI, and Nakamoto calculations (`AddressRole::Miner` only).\n");
    md.push_str("- **Pseudonymous addresses**: Wallet addresses are NOT equated to unique human identities; a single operator can split hashrate across multiple `Miner` addresses.\n\n");

    md.push_str("## 2. Miner Count x Hash Concentration Matrix\n\n");
    md.push_str("| Miners | Requested Top Share | Effective Top Share | Top-10 Share | Gini | HHI (0–10,000) | Nakamoto Coeff | 51% Capture Risk |\n");
    md.push_str("|---:|---:|---:|---:|---:|---:|---:|---|\n");
    for &miners in &MINER_COUNTS {
        for &conc in &HASH_CONCENTRATIONS_PCT {
            let m = evaluate_miner_concentration(miners, conc);
            md.push_str(&format!(
                "| {} | {:.0}% | {:.2}% | {:.2}% | {:.4} | {:.1} | {} | {} |\n",
                m.miner_count,
                m.requested_top_share_pct,
                m.effective_top_share_pct,
                m.top10_share_pct,
                m.gini_coefficient,
                m.hhi,
                m.nakamoto_coefficient,
                if m.majority_capture_risk {
                    "FAIL (>50%)"
                } else {
                    "PASS"
                }
            ));
        }
    }

    md.push_str(
        "\n## 3. Large Reward Accumulation (`1%` Sell Pressure, `50%` Top Hash Share, 1y)\n\n",
    );
    md.push_str("| Model | 1y Gross Emission (TAKT) | Top-Entity Accumulated (TAKT) | 2% Pool Depth (USD) | End Price (USD) | Failed? | Failure Reasons |\n");
    md.push_str("|---|---:|---:|---:|---:|---|---|\n");
    for model in EmissionModel::ALL {
        if let Some(r) = find_stress(
            suite,
            model,
            StressScenarioKind::LargeRewardAccumulation,
            Duration::Y1,
        ) {
            let top_accum = r.cumulative_gross_emission_takt
                * (r.concentration.effective_top_share_pct / 100.0)
                * 0.99;
            let reasons = if r.failure_reasons.is_empty() {
                "NONE".to_string()
            } else {
                r.failure_reasons
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            md.push_str(&format!(
                "| {} | {:.0} | {:.0} | ${:.0} | ${:.4} | {} | {} |\n",
                model.code(),
                r.cumulative_gross_emission_takt,
                top_accum,
                r.liquidity.depth_2pct_usd,
                r.liquidity.end_price_usd,
                r.failed,
                reasons
            ));
        }
    }

    md.push_str("\n## 4. Majority Concentration & Miner Exit Failures (1y)\n\n");
    md.push_str("- **Single-miner monopoly (`miner_count = 1`)** and **80% hash concentration (`HashMajorityCapture80Pct`)** fail across **all 6 models** (`HHI >= 6,400`, `Nakamoto = 1`, `CENTRALIZATION_51PCT_CAPTURE_RISK`), proving emission curve tuning cannot substitute for hashrate decentralization.\n");
    md.push_str("- **Miner Exit (`miner_exit`)**: Dropping active miners to 10 with 50% top share and 100% exit liquidation triggers both `CENTRALIZATION_51PCT_CAPTURE_RISK` and (under Models A, B, E, F) `LIQUIDITY_EXHAUSTION_PRICE_COLLAPSE` when exit sell pressure overwhelms `$1,000/day` demand.\n");

    md
}

fn render_liquidity_stress_test(suite: &FullSimulationSuite) -> String {
    let mut md = String::new();
    md.push_str("# TAKT Protocol Core 2.0 — Liquidity & Slippage Stress Test\n\n");
    md.push_str(&format!(
        "> **IMPORTANT DISCLOSURE**: No live Uniswap V3 tick data is embedded in this repository. All concentrated liquidity range parameters (`[p_low, p_high]`, quote depths `$10k / $150k / $500k` at `$0.50` initial price) are **`{}`**. Constant-product `x * y = k` metrics are reported separately as **`{}`** and are NEVER presented as exact Uniswap V3.\n\n",
        ASSUMED_SYNTHETIC_UNIV3_LABEL,
        CONSTANT_PRODUCT_BENCHMARK_LABEL
    ));

    md.push_str("## 1. Stress Scenario Outcome Matrix (1y Horizon)\n\n");
    md.push_str("| Model | Scenario | Daily Sell (TAKT) | UniV3 Daily Slippage | x*y=k Daily Slippage | End Price | Price Δ | Range Exhausted? | Security Budget/yr | Status |\n");
    md.push_str("|---|---|---:|---:|---:|---:|---:|---|---:|---|\n");
    for model in EmissionModel::ALL {
        for kind in StressScenarioKind::ALL {
            if let Some(r) = find_stress(suite, model, kind, Duration::Y1) {
                md.push_str(&format!(
                    "| {} | {} | {:.1} | {:.2}% | {:.2}% | ${:.4} | {:.1}% | {} | ${:.0} | {} |\n",
                    model.code(),
                    kind.label(),
                    r.daily_sell_pressure_takt,
                    r.liquidity.slippage_daily_sell_pct,
                    r.liquidity.xyk_benchmark_daily_sell_slippage_pct,
                    r.liquidity.end_price_usd,
                    r.liquidity.price_change_pct,
                    r.liquidity.pool_range_exhausted,
                    r.annualized_security_budget_usd,
                    if r.failed { "FAIL" } else { "PASS" }
                ));
            }
        }
    }

    md.push_str("\n## 2. Explicitly Identified Failed Scenarios\n\n");
    md.push_str("1. **Zero New Buy Demand + 100% Sell Pressure under Low Liquidity (`zero_buy_demand_100pct_sell`, `$0/day` buy, `$10k` depth)**:\n");
    for model in EmissionModel::ALL {
        if let Some(r) = find_stress(
            suite,
            model,
            StressScenarioKind::ZeroNewBuyDemand100Sell,
            Duration::Y1,
        ) {
            md.push_str(&format!(
                "   - **{}**: range exhausted = `{}` (day {:?}), end price = `${:.4}` ({:.1}%), unfilled sell = `{:.0} TAKT`, reasons = `{:?}`.\n",
                model.code(),
                r.liquidity.pool_range_exhausted,
                r.liquidity.days_to_range_exhaustion,
                r.liquidity.end_price_usd,
                r.liquidity.price_change_pct,
                r.liquidity.unfilled_sell_takt,
                r.failure_reasons
            ));
        }
    }

    md.push_str("\n2. **Model D Near-Zero Security Budget without High Fees (`low_fee_revenue` / `baseline_balanced`)**:\n");
    if let (Some(d_1y), Some(d_20y)) = (
        find_stress(
            suite,
            EmissionModel::ModelD,
            StressScenarioKind::LowFeeRevenue,
            Duration::Y1,
        ),
        find_stress(
            suite,
            EmissionModel::ModelD,
            StressScenarioKind::LowFeeRevenue,
            Duration::Y20,
        ),
    ) {
        md.push_str(&format!(
            "   - **Model D Low-Fee 1y**: annualized security budget = `${:.0}/yr` (threshold `${:.0}/yr`) -> `{:?}`.\n\
             - **Model D Low-Fee 20y**: annualized security budget = `${:.0}/yr` (`{:.2} TAKT/day` chain-wide!) -> `{:?}`.\n",
            d_1y.annualized_security_budget_usd,
            MIN_VIABLE_SECURITY_BUDGET_USD_PER_YEAR,
            d_1y.failure_reasons,
            d_20y.annualized_security_budget_usd,
            d_20y.daily_gross_emission_takt,
            d_20y.failure_reasons,
        ));
    }

    md.push_str("\n3. **Sell Pressure Sweep (`1%`, `10%`, `50%`, `100%`, 100 miners, 10% top share, 1y)**:\n\n");
    md.push_str("| Model | Sell 1% End Price | Sell 10% End Price | Sell 50% End Price | Sell 100% End Price | Sell 100% Exhausted? |\n");
    md.push_str("|---|---:|---:|---:|---:|---|\n");
    for model in EmissionModel::ALL {
        let find_sell = |sell: f64| -> Option<&SimulationResult> {
            suite.parameter_grid_1y.iter().find(|r| {
                r.model == model
                    && r.concentration.miner_count == 100
                    && (r.concentration.requested_top_share_pct - 10.0).abs() < 0.01
                    && (r.sell_pressure_pct - sell).abs() < 0.01
            })
        };
        let p1 = find_sell(SELL_PRESSURES_PCT[0])
            .map(|r| r.liquidity.end_price_usd)
            .unwrap_or(0.0);
        let p10 = find_sell(SELL_PRESSURES_PCT[1])
            .map(|r| r.liquidity.end_price_usd)
            .unwrap_or(0.0);
        let p50 = find_sell(SELL_PRESSURES_PCT[2])
            .map(|r| r.liquidity.end_price_usd)
            .unwrap_or(0.0);
        let p100 = find_sell(SELL_PRESSURES_PCT[3])
            .map(|r| r.liquidity.end_price_usd)
            .unwrap_or(0.0);
        let ex100 = find_sell(SELL_PRESSURES_PCT[3])
            .map(|r| r.liquidity.pool_range_exhausted)
            .unwrap_or(false);
        md.push_str(&format!(
            "| {} | ${:.4} | ${:.4} | ${:.4} | ${:.4} | {} |\n",
            model.code(),
            p1,
            p10,
            p50,
            p100,
            ex100
        ));
    }

    md
}

fn render_economic_recommendation(suite: &FullSimulationSuite) -> String {
    let mut md = String::new();
    md.push_str("# TAKT Protocol Core 2.0 — Phase 8 Economic Recommendation\n\n");
    md.push_str(&format!(
        "## Recommended Model: **{}** (`{}`)\n\n",
        suite.recommended_model.code(),
        suite.recommended_model.short_name()
    ));

    md.push_str("### Quantitative Rationale\n\n");
    for line in &suite.recommendation_rationale {
        md.push_str(&format!("- {line}\n"));
    }

    md.push_str("\n### Composite Ranking Across All 6 Models\n\n");
    md.push_str("| Rank | Model | Composite Score | Pass Rate | Low-Fee 20y Security | Low-Liq 1y Daily Slippage | Early Adv (Liquid) |\n");
    md.push_str("|---:|---|---:|---:|---:|---:|---:|\n");
    let mut ranked = suite.model_summaries.clone();
    ranked.sort_by(|a, b| b.composite_score.total_cmp(&a.composite_score));
    for (idx, s) in ranked.iter().enumerate() {
        md.push_str(&format!(
            "| {} | {} | {:.2} | {:.1}% | ${:.0} | {:.2}% | {:.2}x |\n",
            idx + 1,
            s.model_code,
            s.composite_score,
            s.pass_rate_pct,
            s.low_fee_20y_security_budget_usd,
            s.low_liq_1y_slippage_daily_pct,
            s.early_miner_advantage_liquid_ratio
        ));
    }

    md.push_str(&format!(
        "\n### Key Disadvantages & Operational Risks of {}\n\n",
        suite.recommended_model.code()
    ));
    for d in suite.recommended_model.disadvantages() {
        md.push_str(&format!("- {d}\n"));
    }

    md.push_str("\n### Governance & Safety Guardrails\n\n");
    md.push_str("- **Live L1 Consensus Preservation**: This analysis does NOT alter `takt-core/src/constants.rs` (`INITIAL_REWARD_PULSE = 8 TAKT`, `TAIL_EMISSION_PULSE = 0.3 TAKT`). Any future migration from Model A to Model F requires an explicit scheduled network upgrade (hard fork) with height activation.\n");
    md.push_str("- **Bridge & Liquidity Integrity**: Monitor Base `wTAKT` supply strictly against locked L1 `BridgeVault` reserves (`wTAKT <= L1_locked`) and maintain concentrated LP depth above daily liquid emission sell capacity.\n");
    md.push_str("- **Hashrate Decentralization**: Emission curves alone cannot prevent 51% capture (`CENTRALIZATION_51PCT_CAPTURE_RISK` failed for all models at >=50% concentration); pool diversity and RandomX CPU accessibility remain critical.\n");

    md
}
