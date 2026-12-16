# TAKT Protocol Core 2.0 — Emission Proposal & Models A–F

All alternative emission curves (Models B–F) are isolated strictly inside the `takt-economics` simulation engine; live `takt-core` consensus rules remain unchanged.

## 1. Model Parameter Matrix

| Model | Initial Reward | Halving / Half-Life | Tail Floor | Fee Burn | Decay Curve | Vesting Schedule |
|---|---:|---:|---:|---:|---|---|
| Model A | 8.0000 TAKT | 6307200 blocks | 0.3000 TAKT | 50% | DiscreteHalving | 100% immediate |
| Model B | 1.0000 TAKT | 6307200 blocks | 0.0500 TAKT | 50% | DiscreteHalving | 100% immediate |
| Model C | 0.1000 TAKT | 6307200 blocks | 0.0050 TAKT | 50% | DiscreteHalving | 100% immediate |
| Model D | 0.0100 TAKT | 6307200 blocks | 0.0005 TAKT | 50% | DiscreteHalving | 100% immediate |
| Model E | 4.0000 TAKT | 6307200 blocks | 0.1500 TAKT | 50% | DiscreteHalving | 25% immediate, 75% linear over 90d (388800 blocks) |
| Model F | 2.0000 TAKT | 3153600 blocks | 0.1000 TAKT | 50% | SmoothExponentialDaily | 35% immediate, 65% linear over 90d (388800 blocks) |

## 2. Vesting Unlock Schedules (Models A, E, F)

### Model A

| Horizon | Days | Blocks | Gross Minted (TAKT) | Unlocked (TAKT) | Locked Escrow (TAKT) | Unlocked % |
|---|---:|---:|---:|---:|---:|---:|
| 24h | 1 | 4320 | 34560.00 | 34560.00 | 0.00 | 100.00% |
| 7d | 7 | 30240 | 241920.00 | 241920.00 | 0.00 | 100.00% |
| 30d | 30 | 129600 | 1036800.00 | 1036800.00 | 0.00 | 100.00% |
| 90d | 90 | 388800 | 3110400.00 | 3110400.00 | 0.00 | 100.00% |
| 1y | 365 | 1576800 | 12614400.00 | 12614400.00 | 0.00 | 100.00% |
| 5y | 1825 | 7884000 | 56764800.00 | 56764800.00 | 0.00 | 100.00% |
| 10y | 3650 | 15768000 | 81993600.00 | 81993600.00 | 0.00 | 100.00% |
| 20y | 7300 | 31536000 | 97761600.00 | 97761600.00 | 0.00 | 100.00% |

### Model E

| Horizon | Days | Blocks | Gross Minted (TAKT) | Unlocked (TAKT) | Locked Escrow (TAKT) | Unlocked % |
|---|---:|---:|---:|---:|---:|---:|
| 24h | 1 | 4320 | 17280.00 | 4391.98 | 12888.02 | 25.42% |
| 7d | 7 | 30240 | 120960.00 | 33767.88 | 87192.12 | 27.92% |
| 30d | 30 | 129600 | 518400.00 | 194399.50 | 324000.50 | 37.50% |
| 90d | 90 | 388800 | 1555200.00 | 971998.50 | 583201.50 | 62.50% |
| 1y | 365 | 1576800 | 6307200.00 | 5723998.50 | 583201.50 | 90.75% |
| 5y | 1825 | 7884000 | 28382400.00 | 28090799.25 | 291600.75 | 98.97% |
| 10y | 3650 | 15768000 | 40996800.00 | 40850999.62 | 145800.38 | 99.64% |
| 20y | 7300 | 31536000 | 48880800.00 | 48844349.91 | 36450.09 | 99.93% |

### Model F

| Horizon | Days | Blocks | Gross Minted (TAKT) | Unlocked (TAKT) | Locked Escrow (TAKT) | Unlocked % |
|---|---:|---:|---:|---:|---:|---:|
| 24h | 1 | 4320 | 8640.00 | 3055.19 | 5584.81 | 35.36% |
| 7d | 7 | 30240 | 60308.08 | 22633.89 | 37674.19 | 37.53% |
| 30d | 30 | 129600 | 255664.55 | 117310.71 | 138353.83 | 45.88% |
| 90d | 90 | 388800 | 745656.04 | 506767.80 | 238888.24 | 67.96% |
| 1y | 365 | 1576800 | 2666423.04 | 2482431.88 | 183991.16 | 93.10% |
| 5y | 1825 | 7884000 | 7494528.51 | 7448528.53 | 45999.98 | 99.39% |
| 10y | 3650 | 15768000 | 8862589.12 | 8849953.09 | 12636.03 | 99.86% |
| 20y | 7300 | 31536000 | 10439389.12 | 10426753.09 | 12636.03 | 99.88% |

## 3. Model F Vesting Sensitivity (`BaselineBalanced` vs `ProlongedLowLiquidity`)

- **30d Prolonged Low Liquidity ($10k depth)**: Model F limits daily liquid unlocked sell pressure to `4757.98 TAKT/day` (price impact `-54.53%`, range exhausted = `false`) vs Model A's `34560.00 TAKT/day` (price impact `-75.00%`, range exhausted = `true`).

## 4. Structural Disadvantages of Every Model

### Model A
- High initial issuance overhang (8 TAKT/block = 34,560 TAKT/day = 12.61M TAKT/yr) creates heavy early sell pressure under low liquidity.
- Large early-miner advantage ratio (26.67x Year-1 vs tail era) concentrates supply in early/GPU-dominant miners.
- Highest perpetual tail inflation burden (0.3 TAKT/block = 473,040 TAKT/yr) requires sustained organic demand post-Year 20.

### Model B
- 8x lower Year-1 security budget than Model A reduces initial PoW hashprice at low token prices.
- Still retains a 20.0x early-to-tail emission ratio and 4-year discrete halving step shocks.
- Zero vesting protection: 100% of block rewards can hit thin early orderbooks immediately.

### Model C
- Very low initial subsidy (0.1 TAKT/block = 432 TAKT/day) threatens early PoW security budget unless token price or fee volume is high.
- Slow liquidity seeding limits natural distribution across exchanges and LPs without external treasury grants.
- Retains 20.0x early-to-tail ratio without vesting dampening.

### Model D
- Critical PoW security budget deficit: 0.01 TAKT/block (43.2 TAKT/day) and 0.0005 TAKT tail (2.16 TAKT/day) fail to cover hardware/power opex without massive fee revenue.
- High vulnerability to cheap 51% / majority-hash attacks during low-fee adoption phases.
- Extreme scarcity early on impairs organic LP depth formation and merchant channel liquidity.

### Model E
- Protocol-level vesting escrow increases state complexity (locked vs liquid balance tracking in wallets/RPC/explorers).
- Still emits 4 TAKT/block gross (6.31M TAKT/yr initially), creating a predictable 90-day cliff/wave unlock overhang as cohorts mature.
- 4-year halving retains abrupt 50% subsidy drop events.

### Model F
- Requires protocol-level vesting escrow tracking (35% immediate / 65% 90-day linear unlock), adding consensus/UX complexity over Model A.
- Faster 2-year exponential decay halves miner subsidy twice as fast as 4-year halvings, requiring fee adoption to ramp by Year 6.
- Smooth daily decay changes per-block reward every 4,320 blocks rather than simple era bit-shifts.

