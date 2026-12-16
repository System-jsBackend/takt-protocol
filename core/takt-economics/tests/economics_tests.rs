//! Unit and integration tests for TAKT Phase 8 economic simulations.

use takt_core::constants::{
    compute_block_reward_pulse, compute_fee_split, HALVING_INTERVAL_BLOCKS, INITIAL_REWARD_PULSE,
    PULSE_PER_TAKT, TAIL_EMISSION_PULSE,
};
use takt_economics::{
    build_miner_shares, compute_gini, compute_hhi, compute_nakamoto_coefficient,
    evaluate_address_book_miner_concentration, evaluate_miner_concentration,
    evaluate_single_sell_slippage, run_full_simulation_suite, run_simulation,
    simulate_emission_horizon, verify_takt_core_constants, write_all_reports, AddressRole,
    AssumedUniV3PoolConfig, Duration, EconomicSupplyLedger, EconomicsError, EmissionModel,
    FailureReason, StressScenarioKind, TrackedAddress, ASSUMED_SYNTHETIC_UNIV3_LABEL,
    BLOCKS_PER_DAY, CONSTANT_PRODUCT_BENCHMARK_LABEL, HASH_CONCENTRATIONS_PCT, MINER_COUNTS,
    VESTING_90D_BLOCKS,
};

#[test]
fn test_takt_core_constants_and_model_a_exact_parity() {
    let snap = verify_takt_core_constants().expect("takt-core constants must verify cleanly");
    assert_eq!(snap.initial_reward_pulse, 8 * PULSE_PER_TAKT);
    assert_eq!(snap.tail_emission_pulse, 300_000_000_000);
    assert_eq!(snap.halving_interval_blocks, 6_307_200);
    assert_eq!(snap.fee_burn_bps, 5_000);

    let model_a = EmissionModel::ModelA.params();
    for era in 0..=20_u64 {
        let h = era * HALVING_INTERVAL_BLOCKS;
        assert_eq!(
            model_a.block_reward_pulse(h),
            compute_block_reward_pulse(h),
            "Model A must match takt-core at era {era}"
        );
        assert_eq!(
            model_a.block_reward_pulse(h + 1234),
            compute_block_reward_pulse(h + 1234)
        );
    }

    let (burned, miner) = model_a.split_fee(123_456_789);
    assert_eq!((burned, miner), compute_fee_split(123_456_789));
}

#[test]
fn test_models_b_c_d_tails_not_overridden_by_0_3_takt() {
    let b = EmissionModel::ModelB.params();
    let c = EmissionModel::ModelC.params();
    let d = EmissionModel::ModelD.params();

    assert_ne!(b.tail_emission_pulse, TAIL_EMISSION_PULSE);
    assert_eq!(b.block_reward_pulse(0), PULSE_PER_TAKT); // 1 TAKT
    assert_eq!(
        b.block_reward_pulse(HALVING_INTERVAL_BLOCKS * 10),
        50_000_000_000 // 0.05 TAKT
    );

    assert_eq!(c.block_reward_pulse(0), 100_000_000_000); // 0.1 TAKT
    assert_eq!(
        c.block_reward_pulse(HALVING_INTERVAL_BLOCKS * 10),
        5_000_000_000 // 0.005 TAKT
    );

    assert_eq!(d.block_reward_pulse(0), 10_000_000_000); // 0.01 TAKT
    assert_eq!(
        d.block_reward_pulse(HALVING_INTERVAL_BLOCKS * 10),
        500_000_000 // 0.0005 TAKT
    );

    // Ensure live L1 constant was untouched
    assert_eq!(INITIAL_REWARD_PULSE, 8 * PULSE_PER_TAKT);
    assert_eq!(TAIL_EMISSION_PULSE, 300_000_000_000);
}

#[test]
fn test_vesting_exact_block_by_block_parity_and_conservation() {
    for model in [EmissionModel::ModelE, EmissionModel::ModelF] {
        let params = model.params();
        let v = params.vesting.expect("Models E and F must have vesting");
        assert_eq!(v.vesting_blocks, VESTING_90D_BLOCKS);

        // Brute-force per-block check at 24h (1 day) and 7d (7 days)
        for days in [1_u64, 7, 30] {
            let total_blocks = days * BLOCKS_PER_DAY;
            let mut brute_gross: u128 = 0;
            let mut brute_unlocked: u128 = 0;

            for b in 0..total_blocks {
                let r = params.block_reward_pulse(b);
                let (imm, vest) = params.split_reward_vesting(r);
                let elapsed = (total_blocks - 1 - b).min(v.vesting_blocks);
                let vest_unlocked =
                    vest.saturating_mul(elapsed as u128) / (v.vesting_blocks as u128);
                brute_gross += r;
                brute_unlocked += imm + vest_unlocked;
            }

            let fast = simulate_emission_horizon(&params, days, 0);
            assert_eq!(
                fast.gross_emission_pulse, brute_gross,
                "gross mismatch for {:?} at {}d",
                model, days
            );
            assert_eq!(
                fast.unlocked_emission_pulse, brute_unlocked,
                "unlocked mismatch for {:?} at {}d",
                model, days
            );
            assert_eq!(
                fast.unlocked_emission_pulse + fast.locked_vesting_pulse,
                fast.gross_emission_pulse
            );
        }

        // Conservation across all 8 horizons up to 20y
        for dur in Duration::ALL {
            let h = simulate_emission_horizon(&params, dur.days(), 1_000_000_000);
            assert_eq!(
                h.unlocked_emission_pulse + h.locked_vesting_pulse,
                h.gross_emission_pulse
            );
            assert_eq!(
                h.fee_burned_pulse + h.miner_fees_pulse,
                h.total_tx_fees_pulse
            );
        }
    }
}

#[test]
fn test_wtakt_bridge_no_double_counting() {
    let gross = 5_000_000 * PULSE_PER_TAKT;
    let burned = 10_000 * PULSE_PER_TAKT;
    let mut ledger = EconomicSupplyLedger::from_emission(gross, gross, 0, burned)
        .expect("valid emission ledger");

    let initial_circ = ledger.effective_economic_circulating_pulse();
    assert_eq!(initial_circ, gross - burned);

    // Bridge 1,250,000 TAKT to Base wTAKT
    let bridge_amt = 1_250_000 * PULSE_PER_TAKT;
    ledger
        .bridge_lock_and_mint_wtakt(bridge_amt)
        .expect("bridge lock/mint must succeed");

    assert_eq!(ledger.l1_bridge_vault_locked_pulse, bridge_amt);
    assert_eq!(ledger.w_takt_base_supply_pulse, bridge_amt);
    // Economic circulating supply MUST remain identical (no double counting!)
    assert_eq!(ledger.effective_economic_circulating_pulse(), initial_circ);
    assert_eq!(
        ledger.naive_double_counted_supply_pulse(),
        initial_circ + bridge_amt
    );

    // Burn 500,000 wTAKT back to L1
    let burn_amt = 500_000 * PULSE_PER_TAKT;
    ledger
        .bridge_burn_wtakt_and_unlock(burn_amt)
        .expect("bridge burn/unlock must succeed");
    assert_eq!(ledger.effective_economic_circulating_pulse(), initial_circ);
    assert_eq!(ledger.w_takt_base_supply_pulse, bridge_amt - burn_amt);

    // Undercollateralized bridge must fail invariant check
    ledger.w_takt_base_supply_pulse += 1;
    let err = ledger.verify_invariants().unwrap_err();
    assert!(matches!(
        err,
        EconomicsError::BridgeReserveUndercollateralized { .. }
    ));
}

#[test]
fn test_address_role_separation_and_sybil_caveat() {
    let addresses = vec![
        TrackedAddress::new(
            "uniswap_pool",
            AddressRole::Pool,
            9_000_000 * PULSE_PER_TAKT,
        ),
        TrackedAddress::new(
            "treasury_vault",
            AddressRole::TreasuryVault,
            5_000_000 * PULSE_PER_TAKT,
        ),
        TrackedAddress::new(
            "cex_hot_wallet",
            AddressRole::Exchange,
            4_000_000 * PULSE_PER_TAKT,
        ),
        TrackedAddress::new(
            "l1_bridge_lockbox",
            AddressRole::BridgeVault,
            2_000_000 * PULSE_PER_TAKT,
        ),
        TrackedAddress::new("miner_1", AddressRole::Miner, 100 * PULSE_PER_TAKT),
        TrackedAddress::new("miner_2", AddressRole::Miner, 100 * PULSE_PER_TAKT),
        TrackedAddress::new("miner_3", AddressRole::Miner, 100 * PULSE_PER_TAKT),
        TrackedAddress::new("miner_4", AddressRole::Miner, 100 * PULSE_PER_TAKT),
    ];

    // Confirm addresses are never marked as human identities
    assert!(addresses
        .iter()
        .all(|a| !a.represents_unique_human_identity));

    // Only the 4 Miner addresses should be evaluated (equal 25% each -> Gini=0, HHI=2500, Nakamoto=3)
    let conc = evaluate_address_book_miner_concentration(&addresses);
    assert_eq!(conc.miner_count, 4);
    assert!((conc.effective_top_share_pct - 25.0).abs() < 1e-6);
    assert!(conc.gini_coefficient < 1e-9);
    assert!((conc.hhi - 2_500.0).abs() < 1e-6);
    assert_eq!(conc.nakamoto_coefficient, 3);
}

#[test]
fn test_concentration_metrics_grid() {
    for &n in &MINER_COUNTS {
        for &c in &HASH_CONCENTRATIONS_PCT {
            let shares = build_miner_shares(n, c / 100.0);
            assert_eq!(shares.len(), n);
            let sum: f64 = shares.iter().sum();
            assert!((sum - 1.0).abs() < 1e-9, "shares sum {sum} != 1.0");
            let g = compute_gini(&shares);
            let h = compute_hhi(&shares);
            let nak = compute_nakamoto_coefficient(&shares);
            assert!((0.0..=1.0).contains(&g));
            assert!((0.0..=10_000.0).contains(&h));
            assert!(nak >= 1 && nak <= n);
        }
    }

    let uniform_100 = evaluate_miner_concentration(100, 1.0);
    assert!(uniform_100.gini_coefficient < 1e-9);
    assert!((uniform_100.hhi - 100.0).abs() < 1e-6);
    assert_eq!(uniform_100.nakamoto_coefficient, 51);
    assert!(!uniform_100.majority_capture_risk);

    let mono = evaluate_miner_concentration(1, 100.0);
    assert_eq!(mono.nakamoto_coefficient, 1);
    assert!((mono.hhi - 10_000.0).abs() < 1e-6);
    assert!(mono.majority_capture_risk);
}

#[test]
fn test_synthetic_univ3_vs_xyk_separation_and_exhaustion() {
    let cfg = AssumedUniV3PoolConfig::prolonged_low_liquidity(0.50);
    assert!(cfg.is_assumed_synthetic);
    assert_eq!(cfg.assumption_label, ASSUMED_SYNTHETIC_UNIV3_LABEL);

    // Moderate trade inside [0.125, 2.00] range
    let moderate = evaluate_single_sell_slippage(&cfg, 0.50, 2_000.0);
    assert_eq!(
        moderate.univ3_assumption_label,
        ASSUMED_SYNTHETIC_UNIV3_LABEL
    );
    assert_eq!(
        moderate.xyk_benchmark_label,
        CONSTANT_PRODUCT_BENCHMARK_LABEL
    );
    assert!(!moderate.univ3_range_exhausted);
    // Concentrated UniV3 and full-range x*y=k MUST give distinct slippage figures
    assert!((moderate.univ3_slippage_pct - moderate.xyk_slippage_pct).abs() > 0.1);

    // Massive dump drains the $10k synthetic UniV3 range completely
    let dump = evaluate_single_sell_slippage(&cfg, 0.50, 100_000.0);
    assert!(dump.univ3_range_exhausted);
    assert!(dump.univ3_unfilled_takt > 0.0);
    assert!((dump.univ3_post_spot_price_usd - cfg.p_low_usd).abs() < 1e-9);
}

#[test]
fn test_identified_failure_scenarios() {
    // 1. Zero buy demand + 100% sell under low liquidity fails across high/medium emission models
    let zero_buy_a = run_simulation(
        "test",
        &StressScenarioKind::ZeroNewBuyDemand100Sell
            .into_config(EmissionModel::ModelA, Duration::Y1),
    )
    .expect("sim succeeds");
    assert!(zero_buy_a.failed);
    assert!(zero_buy_a
        .failure_reasons
        .contains(&FailureReason::LiquidityExhaustionAndPriceCollapse));
    assert!(zero_buy_a.liquidity.pool_range_exhausted);

    // 2. Model D near-zero security budget under low fees
    let model_d_low_fee = run_simulation(
        "test",
        &StressScenarioKind::LowFeeRevenue.into_config(EmissionModel::ModelD, Duration::Y1),
    )
    .expect("sim succeeds");
    assert!(model_d_low_fee.failed);
    assert!(model_d_low_fee
        .failure_reasons
        .contains(&FailureReason::InsufficientSecurityBudget));

    // 3. 80% hash concentration fails centralization check regardless of emission model
    for model in EmissionModel::ALL {
        let conc_80 = run_simulation(
            "test",
            &StressScenarioKind::HashMajorityCapture80Pct.into_config(model, Duration::Y1),
        )
        .expect("sim succeeds");
        assert!(conc_80.failed);
        assert!(conc_80
            .failure_reasons
            .contains(&FailureReason::CentralizationCaptureRisk));
    }
}

#[test]
fn test_full_simulation_suite_and_report_writing() {
    let suite = run_full_simulation_suite().expect("full suite must run cleanly");
    assert_eq!(suite.model_timelines.len(), 6 * 8);
    assert_eq!(suite.stress_scenarios.len(), 6 * 10 * 8);
    assert_eq!(suite.parameter_grid_1y.len(), 6 * 5 * 5 * 4);
    assert_eq!(suite.model_summaries.len(), 6);

    let temp_root = std::env::temp_dir().join("takt_economics_test_reports");
    let _ = std::fs::remove_dir_all(&temp_root);
    let written = write_all_reports(&temp_root, &suite).expect("reports must write cleanly");
    assert_eq!(written.len(), 7);

    let csv = std::fs::read_to_string(temp_root.join("economics-results.csv")).unwrap();
    // Header + 480 stress + 600 grid = 1081 lines
    assert_eq!(csv.lines().count(), 1 + 480 + 600);

    let json = std::fs::read_to_string(temp_root.join("economics-results.json")).unwrap();
    assert!(json.contains("ASSUMED_SYNTHETIC_UNIV3_NO_LIVE_TICK_DATA"));
    let _ = std::fs::remove_dir_all(&temp_root);
}
