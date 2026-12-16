# TAKT Protocol Core 2.0 — Phase 8 Economic Recommendation

## Recommended Model: **Model F** (`F_SmoothExp_2_Tail0.1_Vest`)

### Quantitative Rationale

- Model F achieves the highest composite score across 180 simulated stress/grid runs per model.
- Combines 4x lower initial block subsidy than Model A (2 TAKT vs 8 TAKT) with 35% immediate / 65% 90-day linear vesting, reducing Day-1 immediate sell overhang by 11.4x (0.70 TAKT/block vs 8.0 TAKT/block).
- Smooth daily exponential decay (2-year half-life) eliminates abrupt 4-year halving cliff shocks while converging to a sustainable 0.10 TAKT/block perpetual tail (157,680 TAKT/yr, maintaining >$78k/yr baseline PoW security at $0.50 even under near-zero fee revenue).
- Avoids Model D's fatal security budget collapse (<$8k/yr at Year 1 and <$400/yr at Year 20 without high fees) and Model A's heavy early liquidity exhaustion.

### Composite Ranking Across All 6 Models

| Rank | Model | Composite Score | Pass Rate | Low-Fee 20y Security | Low-Liq 1y Daily Slippage | Early Adv (Liquid) |
|---:|---|---:|---:|---:|---:|---:|
| 1 | Model F | 53.38 | 40.0% | $394220 | 7.55% | 7.00x |
| 2 | Model E | 48.70 | 38.9% | $985520 | 17.97% | 6.67x |
| 3 | Model B | 44.62 | 41.1% | $246395 | 5.39% | 20.00x |
| 4 | Model C | 35.53 | 40.0% | $24657 | 0.83% | 20.00x |
| 5 | Model A | 27.37 | 38.3% | $1971020 | 30.31% | 26.67x |
| 6 | Model D | 23.74 | 35.6% | $2483 | 0.35% | 20.00x |

### Key Disadvantages & Operational Risks of Model F

- Requires protocol-level vesting escrow tracking (35% immediate / 65% 90-day linear unlock), adding consensus/UX complexity over Model A.
- Faster 2-year exponential decay halves miner subsidy twice as fast as 4-year halvings, requiring fee adoption to ramp by Year 6.
- Smooth daily decay changes per-block reward every 4,320 blocks rather than simple era bit-shifts.

### Governance & Safety Guardrails

- **Live L1 Consensus Preservation**: This analysis does NOT alter `takt-core/src/constants.rs` (`INITIAL_REWARD_PULSE = 8 TAKT`, `TAIL_EMISSION_PULSE = 0.3 TAKT`). Any future migration from Model A to Model F requires an explicit scheduled network upgrade (hard fork) with height activation.
- **Bridge & Liquidity Integrity**: Monitor Base `wTAKT` supply strictly against locked L1 `BridgeVault` reserves (`wTAKT <= L1_locked`) and maintain concentrated LP depth above daily liquid emission sell capacity.
- **Hashrate Decentralization**: Emission curves alone cannot prevent 51% capture (`CENTRALIZATION_51PCT_CAPTURE_RISK` failed for all models at >=50% concentration); pool diversity and RandomX CPU accessibility remain critical.
