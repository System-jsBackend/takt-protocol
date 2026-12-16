# TAKT Protocol Core 2.0 — Whale & Hash Concentration Analysis

## 1. Accounting Scope & Sybil Caveat

- **Role separation**: `Pool`, `TreasuryVault`, `Exchange`, and `BridgeVault` addresses are strictly excluded from miner Gini, HHI, and Nakamoto calculations (`AddressRole::Miner` only).
- **Pseudonymous addresses**: Wallet addresses are NOT equated to unique human identities; a single operator can split hashrate across multiple `Miner` addresses.

## 2. Miner Count x Hash Concentration Matrix

| Miners | Requested Top Share | Effective Top Share | Top-10 Share | Gini | HHI (0–10,000) | Nakamoto Coeff | 51% Capture Risk |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 1% | 100.00% | 100.00% | 0.0000 | 10000.0 | 1 | FAIL (>50%) |
| 1 | 10% | 100.00% | 100.00% | 0.0000 | 10000.0 | 1 | FAIL (>50%) |
| 1 | 25% | 100.00% | 100.00% | 0.0000 | 10000.0 | 1 | FAIL (>50%) |
| 1 | 50% | 100.00% | 100.00% | 0.0000 | 10000.0 | 1 | FAIL (>50%) |
| 1 | 80% | 100.00% | 100.00% | 0.0000 | 10000.0 | 1 | FAIL (>50%) |
| 10 | 1% | 10.00% | 100.00% | 0.0000 | 1000.0 | 5 | PASS |
| 10 | 10% | 10.00% | 100.00% | 0.0000 | 1000.0 | 5 | PASS |
| 10 | 25% | 25.00% | 100.00% | 0.2593 | 1306.5 | 4 | PASS |
| 10 | 50% | 50.00% | 100.00% | 0.4729 | 2802.9 | 2 | FAIL (>50%) |
| 10 | 80% | 80.00% | 100.00% | 0.7291 | 6448.5 | 1 | FAIL (>50%) |
| 100 | 1% | 1.00% | 10.00% | 0.0000 | 100.0 | 51 | PASS |
| 100 | 10% | 10.00% | 32.32% | 0.3479 | 217.8 | 24 | PASS |
| 100 | 25% | 25.00% | 43.60% | 0.4549 | 706.8 | 16 | PASS |
| 100 | 50% | 50.00% | 62.40% | 0.6333 | 2536.4 | 2 | FAIL (>50%) |
| 100 | 80% | 80.00% | 84.96% | 0.8473 | 6405.8 | 1 | FAIL (>50%) |
| 1000 | 1% | 1.00% | 6.57% | 0.2396 | 15.5 | 323 | PASS |
| 1000 | 10% | 10.00% | 17.12% | 0.4101 | 116.7 | 191 | PASS |
| 1000 | 25% | 25.00% | 30.93% | 0.5083 | 636.6 | 109 | PASS |
| 1000 | 50% | 50.00% | 53.95% | 0.6719 | 2505.2 | 2 | PASS |
| 1000 | 80% | 80.00% | 81.58% | 0.8681 | 6400.8 | 1 | FAIL (>50%) |
| 10000 | 1% | 1.00% | 3.68% | 0.3736 | 3.9 | 2187 | PASS |
| 10000 | 10% | 10.00% | 12.44% | 0.4306 | 102.4 | 1738 | PASS |
| 10000 | 25% | 25.00% | 27.03% | 0.5254 | 626.7 | 946 | PASS |
| 10000 | 50% | 50.00% | 51.35% | 0.6836 | 2500.7 | 1 | FAIL (>50%) |
| 10000 | 80% | 80.00% | 80.54% | 0.8734 | 6400.1 | 1 | FAIL (>50%) |

## 3. Large Reward Accumulation (`1%` Sell Pressure, `50%` Top Hash Share, 1y)

| Model | 1y Gross Emission (TAKT) | Top-Entity Accumulated (TAKT) | 2% Pool Depth (USD) | End Price (USD) | Failed? | Failure Reasons |
|---|---:|---:|---:|---:|---|---|
| Model A | 12614400 | 6244128 | $6098 | $2.5000 | true | CENTRALIZATION_51PCT_CAPTURE_RISK, WHALE_ACCUMULATION_OVERHANG |
| Model B | 1576800 | 780516 | $6098 | $2.5000 | true | CENTRALIZATION_51PCT_CAPTURE_RISK, WHALE_ACCUMULATION_OVERHANG |
| Model C | 157680 | 78052 | $6098 | $2.5000 | true | CENTRALIZATION_51PCT_CAPTURE_RISK, WHALE_ACCUMULATION_OVERHANG |
| Model D | 15768 | 7805 | $6098 | $2.5000 | true | CENTRALIZATION_51PCT_CAPTURE_RISK, INSUFFICIENT_SECURITY_BUDGET |
| Model E | 6307200 | 3122064 | $6098 | $2.5000 | true | CENTRALIZATION_51PCT_CAPTURE_RISK, WHALE_ACCUMULATION_OVERHANG |
| Model F | 2666423 | 1319879 | $6098 | $2.5000 | true | CENTRALIZATION_51PCT_CAPTURE_RISK, WHALE_ACCUMULATION_OVERHANG |

## 4. Majority Concentration & Miner Exit Failures (1y)

- **Single-miner monopoly (`miner_count = 1`)** and **80% hash concentration (`HashMajorityCapture80Pct`)** fail across **all 6 models** (`HHI >= 6,400`, `Nakamoto = 1`, `CENTRALIZATION_51PCT_CAPTURE_RISK`), proving emission curve tuning cannot substitute for hashrate decentralization.
- **Miner Exit (`miner_exit`)**: Dropping active miners to 10 with 50% top share and 100% exit liquidation triggers both `CENTRALIZATION_51PCT_CAPTURE_RISK` and (under Models A, B, E, F) `LIQUIDITY_EXHAUSTION_PRICE_COLLAPSE` when exit sell pressure overwhelms `$1,000/day` demand.
