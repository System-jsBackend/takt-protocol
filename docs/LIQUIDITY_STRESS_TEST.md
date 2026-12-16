# TAKT Protocol Core 2.0 — Liquidity & Slippage Stress Test

> **IMPORTANT DISCLOSURE**: No live Uniswap V3 tick data is embedded in this repository. All concentrated liquidity range parameters (`[p_low, p_high]`, quote depths `$10k / $150k / $500k` at `$0.50` initial price) are **`ASSUMED_SYNTHETIC_UNIV3_NO_LIVE_TICK_DATA`**. Constant-product `x * y = k` metrics are reported separately as **`CONSTANT_PRODUCT_XYK_APPROXIMATION_NOT_EXACT_UNIV3`** and are NEVER presented as exact Uniswap V3.

## 1. Stress Scenario Outcome Matrix (1y Horizon)

| Model | Scenario | Daily Sell (TAKT) | UniV3 Daily Slippage | x*y=k Daily Slippage | End Price | Price Δ | Range Exhausted? | Security Budget/yr | Status |
|---|---|---:|---:|---:|---:|---:|---|---:|---|
| Model A | baseline_balanced | 17280.0 | 3.37% | 5.71% | $0.5787 | 15.7% | false | $7309125 | PASS |
| Model A | low_user_demand | 17280.0 | 3.37% | 5.71% | $0.1000 | -80.0% | true | $1261456 | FAIL |
| Model A | high_user_demand | 17280.0 | 1.34% | 1.99% | $2.8935 | 478.7% | false | $36956250 | PASS |
| Model A | miner_exit | 34560.0 | 6.25% | 10.57% | $0.1000 | -80.0% | true | $1261479 | FAIL |
| Model A | low_fee_revenue | 17280.0 | 3.37% | 5.71% | $0.2894 | -42.1% | false | $3650002 | PASS |
| Model A | large_reward_accumulation | 345.6 | 0.36% | 0.41% | $2.5000 | 400.0% | false | $31545855 | FAIL |
| Model A | prolonged_low_liquidity | 17280.0 | 30.31% | 46.44% | $0.1250 | -75.0% | true | $1576820 | FAIL |
| Model A | zero_buy_demand_100pct_sell | 34560.0 | 46.44% | 63.38% | $0.1250 | -75.0% | true | $1576810 | FAIL |
| Model A | hash_concentration_80pct | 17280.0 | 3.37% | 5.71% | $0.5787 | 15.7% | false | $7309125 | FAIL |
| Model A | single_miner_monopoly | 17280.0 | 3.37% | 5.71% | $0.5787 | 15.7% | false | $7309125 | FAIL |
| Model B | baseline_balanced | 2160.0 | 0.69% | 1.01% | $2.5000 | 400.0% | false | $3981420 | PASS |
| Model B | low_user_demand | 2160.0 | 0.69% | 1.01% | $0.2572 | -48.6% | false | $405665 | PASS |
| Model B | high_user_demand | 2160.0 | 0.43% | 0.51% | $3.0000 | 500.0% | false | $5203440 | PASS |
| Model B | miner_exit | 4320.0 | 1.09% | 1.71% | $0.2349 | -53.0% | false | $370416 | FAIL |
| Model B | low_fee_revenue | 2160.0 | 0.69% | 1.01% | $2.3085 | 361.7% | false | $3640049 | PASS |
| Model B | large_reward_accumulation | 43.2 | 0.31% | 0.31% | $2.5000 | 400.0% | false | $3951855 | FAIL |
| Model B | prolonged_low_liquidity | 2160.0 | 5.39% | 9.99% | $0.2315 | -53.7% | false | $365037 | FAIL |
| Model B | zero_buy_demand_100pct_sell | 4320.0 | 9.99% | 17.97% | $0.1250 | -75.0% | true | $197110 | FAIL |
| Model B | hash_concentration_80pct | 2160.0 | 0.69% | 1.01% | $2.5000 | 400.0% | false | $3981420 | FAIL |
| Model B | single_miner_monopoly | 2160.0 | 0.69% | 1.01% | $2.5000 | 400.0% | false | $3981420 | FAIL |
| Model C | baseline_balanced | 216.0 | 0.34% | 0.37% | $2.5000 | 400.0% | false | $433620 | PASS |
| Model C | low_user_demand | 216.0 | 0.34% | 0.37% | $1.0467 | 109.3% | false | $165201 | PASS |
| Model C | high_user_demand | 216.0 | 0.31% | 0.32% | $3.0000 | 500.0% | false | $946080 | PASS |
| Model C | miner_exit | 432.0 | 0.38% | 0.44% | $1.5192 | 203.8% | false | $240139 | FAIL |
| Model C | low_fee_revenue | 216.0 | 0.34% | 0.37% | $2.5000 | 400.0% | false | $394220 | PASS |
| Model C | large_reward_accumulation | 4.3 | 0.30% | 0.30% | $2.5000 | 400.0% | false | $404055 | FAIL |
| Model C | prolonged_low_liquidity | 216.0 | 0.83% | 1.36% | $2.0000 | 300.0% | false | $315675 | FAIL |
| Model C | zero_buy_demand_100pct_sell | 432.0 | 1.36% | 2.40% | $0.1250 | -75.0% | true | $19720 | FAIL |
| Model C | hash_concentration_80pct | 216.0 | 0.34% | 0.37% | $2.5000 | 400.0% | false | $433620 | FAIL |
| Model C | single_miner_monopoly | 216.0 | 0.34% | 0.37% | $2.5000 | 400.0% | false | $433620 | FAIL |
| Model D | baseline_balanced | 21.6 | 0.30% | 0.31% | $2.5000 | 400.0% | false | $78840 | PASS |
| Model D | low_user_demand | 21.6 | 0.30% | 0.31% | $1.3525 | 170.5% | false | $21539 | FAIL |
| Model D | high_user_demand | 21.6 | 0.30% | 0.30% | $3.0000 | 500.0% | false | $520344 | PASS |
| Model D | miner_exit | 43.2 | 0.31% | 0.31% | $2.5000 | 400.0% | false | $40406 | FAIL |
| Model D | low_fee_revenue | 21.6 | 0.30% | 0.31% | $2.5000 | 400.0% | false | $39440 | FAIL |
| Model D | large_reward_accumulation | 0.4 | 0.30% | 0.30% | $2.5000 | 400.0% | false | $49275 | FAIL |
| Model D | prolonged_low_liquidity | 21.6 | 0.35% | 0.41% | $2.0000 | 300.0% | false | $31851 | FAIL |
| Model D | zero_buy_demand_100pct_sell | 43.2 | 0.41% | 0.51% | $0.2577 | -48.5% | false | $4083 | FAIL |
| Model D | hash_concentration_80pct | 21.6 | 0.30% | 0.31% | $2.5000 | 400.0% | false | $78840 | FAIL |
| Model D | single_miner_monopoly | 21.6 | 0.30% | 0.31% | $2.5000 | 400.0% | false | $78840 | FAIL |
| Model E | baseline_balanced | 8640.0 | 1.86% | 3.08% | $1.1574 | 131.5% | false | $7318250 | PASS |
| Model E | low_user_demand | 8640.0 | 1.86% | 3.08% | $0.1000 | -80.0% | true | $630736 | FAIL |
| Model E | high_user_demand | 8640.0 | 0.82% | 1.15% | $3.0000 | 500.0% | false | $19394640 | PASS |
| Model E | miner_exit | 17280.0 | 3.37% | 5.71% | $0.1000 | -80.0% | true | $630759 | FAIL |
| Model E | low_fee_revenue | 8640.0 | 1.86% | 3.08% | $0.5787 | 15.7% | false | $3650003 | PASS |
| Model E | large_reward_accumulation | 172.8 | 0.33% | 0.36% | $2.5000 | 400.0% | false | $15777855 | FAIL |
| Model E | prolonged_low_liquidity | 8640.0 | 17.97% | 30.31% | $0.1250 | -75.0% | true | $788420 | FAIL |
| Model E | zero_buy_demand_100pct_sell | 17280.0 | 30.31% | 46.44% | $0.1250 | -75.0% | true | $788410 | FAIL |
| Model E | hash_concentration_80pct | 8640.0 | 1.86% | 3.08% | $1.1574 | 131.5% | false | $7318250 | FAIL |
| Model E | single_miner_monopoly | 8640.0 | 1.86% | 3.08% | $1.1574 | 131.5% | false | $7318250 | FAIL |
| Model F | baseline_balanced | 3145.0 | 0.87% | 1.33% | $2.5000 | 400.0% | false | $5619612 | PASS |
| Model F | low_user_demand | 3145.0 | 0.87% | 1.33% | $0.1762 | -64.8% | false | $393299 | FAIL |
| Model F | high_user_demand | 3145.0 | 0.49% | 0.61% | $3.0000 | 500.0% | false | $7169270 | PASS |
| Model F | miner_exit | 6290.1 | 1.44% | 2.34% | $0.1605 | -67.9% | false | $358245 | FAIL |
| Model F | low_fee_revenue | 3145.0 | 0.87% | 1.33% | $1.5889 | 217.8% | false | $3546581 | PASS |
| Model F | large_reward_accumulation | 62.9 | 0.31% | 0.32% | $2.5000 | 400.0% | false | $5590047 | FAIL |
| Model F | prolonged_low_liquidity | 3145.0 | 7.55% | 13.81% | $0.1590 | -68.2% | false | $354883 | FAIL |
| Model F | zero_buy_demand_100pct_sell | 6290.1 | 13.81% | 24.10% | $0.1250 | -75.0% | true | $279019 | FAIL |
| Model F | hash_concentration_80pct | 3145.0 | 0.87% | 1.33% | $2.5000 | 400.0% | false | $5619612 | FAIL |
| Model F | single_miner_monopoly | 3145.0 | 0.87% | 1.33% | $2.5000 | 400.0% | false | $5619612 | FAIL |

## 2. Explicitly Identified Failed Scenarios

1. **Zero New Buy Demand + 100% Sell Pressure under Low Liquidity (`zero_buy_demand_100pct_sell`, `$0/day` buy, `$10k` depth)**:
   - **Model A**: range exhausted = `true` (day Some(2)), end price = `$0.1250` (-75.0%), unfilled sell = `12574280 TAKT`, reasons = `[LiquidityExhaustionAndPriceCollapse, SevereSlippageRisk]`.
   - **Model B**: range exhausted = `true` (day Some(10)), end price = `$0.1250` (-75.0%), unfilled sell = `1536680 TAKT`, reasons = `[LiquidityExhaustionAndPriceCollapse, SevereSlippageRisk]`.
   - **Model C**: range exhausted = `true` (day Some(93)), end price = `$0.1250` (-75.0%), unfilled sell = `117560 TAKT`, reasons = `[LiquidityExhaustionAndPriceCollapse, InsufficientSecurityBudget, SevereSlippageRisk]`.
   - **Model D**: range exhausted = `false` (day None), end price = `$0.2577` (-48.5%), unfilled sell = `0 TAKT`, reasons = `[InsufficientSecurityBudget, SevereSlippageRisk]`.
   - **Model E**: range exhausted = `true` (day Some(3)), end price = `$0.1250` (-75.0%), unfilled sell = `6267080 TAKT`, reasons = `[LiquidityExhaustionAndPriceCollapse, SevereSlippageRisk]`.
   - **Model F**: range exhausted = `true` (day Some(7)), end price = `$0.1250` (-75.0%), unfilled sell = `2255751 TAKT`, reasons = `[LiquidityExhaustionAndPriceCollapse, SevereSlippageRisk]`.

2. **Model D Near-Zero Security Budget without High Fees (`low_fee_revenue` / `baseline_balanced`)**:
   - **Model D Low-Fee 1y**: annualized security budget = `$39440/yr` (threshold `$50000/yr`) -> `[InsufficientSecurityBudget]`.
- **Model D Low-Fee 20y**: annualized security budget = `$2483/yr` (`2.70 TAKT/day` chain-wide!) -> `[InsufficientSecurityBudget]`.

3. **Sell Pressure Sweep (`1%`, `10%`, `50%`, `100%`, 100 miners, 10% top share, 1y)**:

| Model | Sell 1% End Price | Sell 10% End Price | Sell 50% End Price | Sell 100% End Price | Sell 100% Exhausted? |
|---|---:|---:|---:|---:|---|
| Model A | $2.5000 | $2.5000 | $0.5787 | $0.2894 | false |
| Model B | $2.5000 | $2.5000 | $2.5000 | $2.3148 | false |
| Model C | $2.5000 | $2.5000 | $2.5000 | $2.5000 | false |
| Model D | $2.5000 | $2.5000 | $2.5000 | $2.5000 | false |
| Model E | $2.5000 | $2.5000 | $1.1574 | $0.5787 | false |
| Model F | $2.5000 | $2.5000 | $2.5000 | $1.5898 | false |
