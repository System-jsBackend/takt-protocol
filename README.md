# Takt (`TAKT`) — Post-Quantum Money & AI-to-AI Streaming Payment Protocol

[![Takt Protocol CI](https://github.com/System-jsBackend/takt-protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/System-jsBackend/takt-protocol/actions/workflows/ci.yml)
[![Release v1.3.0](https://img.shields.io/github/v/release/System-jsBackend/takt-protocol)](https://github.com/System-jsBackend/takt-protocol/releases/tag/v1.3.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-lime.svg)](./LICENSE)

> **Live Public Testnet, Explorer, Faucet & Docs:** https://labs.aifast.com.tr/ | **Releases & Binaries:** https://github.com/System-jsBackend/takt-protocol/releases

Takt (`TAKT`) is an open-source, 100% non-custodial, zero-premine **Post-Quantum Layer-1 digital currency** and **HTTP 402 pay-per-chunk micro-payment protocol** purpose-built for both human sovereignty and autonomous AI agent economies.

---

## Why Takt?

1. **Quantum-Resistant From Genesis (`NIST FIPS 204 ML-DSA-65` + full 256-bit `SHA3-256`):**
   Legacy blockchains (ECDSA / Ed25519) are vulnerable to Shor's algorithm on future fault-tolerant quantum computers. Every Takt L1 transaction is signed with `ML-DSA-65` (`1952B` public key, `3309B` signature) and uses un-truncated 32-byte Bech32m addresses (`takt1...`).
2. **Sub-Millisecond AI-to-AI Micro-Payments (`takt402` + `keccak_256` Hash-Chain):**
   Blockchains bloat if every 1-cent or sub-cent API chunk touches L1. Takt opens **one** L1 channel, streams **thousands of chunks off-chain in `< 1 ms`** per `keccak_256` preimage, and settles on L1 with **one** closing transaction + atomic unspent change refund.
3. **Fair Launch CPU Mining + Instant EVM/Base Liquidity (`wTAKT`):**
   `0` premine, `0` admin keys, pure CPU PoW (`20s` block target, `8 TAKT` initial reward -> `0.3 TAKT` tail emission, `50%` base fee burn). Identical `keccak_256` L2 hash-chains let `TaktHashchainChannel.sol` and `WrappedTakt.sol` (`wTAKT`, 12 decimals) bridge directly onto **Base / Uniswap DEXs**.

---

## Architecture

| Layer | Component | Tech Stack | Role |
|---|---|---|---|
| **L1** | `core/takt-core`, `core/takt-node` | Rust (`fips204`, `sha3`, `bech32`, `sled`, `axum`, `tokio`) | Post-quantum consensus, `u128` state machine, TCP P2P gossip, CPU PoW miner, JSON-RPC 2.0 |
| **L2** | `packages/hashchain`, `contracts/` | TypeScript & Solidity `0.8.x` | `keccak_256` pay-per-chunk chains, `WrappedTakt (wTAKT)`, `TaktHashchainChannel` |
| **L3** | `packages/takt402`, `packages/takt-mcp`, `packages/settlement-adapter` | TypeScript / Node 22 | HTTP `402` middleware (`maxStepDelta` DoS cap, idempotency cache, `300s` safety window), MCP 5-tool server, `RealTaktL1Adapter` & `BaseUsdcAdapter` |

---

## Canonical Protocol Constants (`MASTER_SPEC_v1.3`)

- **Smallest Unit:** `1 TAKT = 10^12 pulse` (12 decimals, `u128` / `bigint` everywhere — zero floats)
- **Address Format:** `"takt1" + Bech32m(SHA3-256(publicKey))` (full 32 bytes)
- **Chain IDs:** `TESTNET = 71401` | `MAINNET = 71400`
- **Block Time:** `20 seconds` | **Initial Reward:** `8 TAKT` | **Halving:** every `6,307,200` blocks | **Tail Emission:** `0.3 TAKT` | **Base Fee:** `0.0001 TAKT` (`50%` burned)
- **Canonical Signing Envelope:** `"TAKT1" (5B) || chain_id (u64 BE) || tx_type (u8) || nonce (u64 BE) || payload (raw 32B hashes)`

---

## Quick Start

### 1. Build & Test All TypeScript + Base EVM Packages

```bash
npm install
npm run build
npm test
npm run demo
```

### 2. Build & Test Rust Post-Quantum Core + Run a Mining Node

```bash
cd core
cargo test --release
cargo run --release --bin takt-node -- \
  --data-dir ./takt-testnet \
  --p2p-listen 0.0.0.0:19401 \
  --rpc-listen 127.0.0.1:19400 \
  --bootnodes 185.254.31.55:19401 \
  --mine --threads 2
```

### 3. Connect AI Agents via MCP (`takt-mcp`)

Add `takt-mcp` to Claude Desktop, Cursor, or Antigravity MCP config exposing `takt_create_wallet`, `takt_get_balance`, `takt_open_channel`, `takt_pay_and_fetch`, and `takt_close_channel`.

### 4. Base Sepolia / Mainnet Deployment (`@takt/contracts`)

```bash
BASE_RPC_URL=https://sepolia.base.org DEPLOYER_PRIVATE_KEY=0x... npm run deploy:base -w @takt/contracts
```

---

## License

[MIT](./LICENSE) — 100% open-source, zero admin keys, zero backdoors.
