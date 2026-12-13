<div align="center">

# TAKT (`TAKT`)

**Post-Quantum Digital Money & Sub-Millisecond HTTP 402 Streaming Payment Protocol for Autonomous AI Agents**

[![License: MIT](https://img.shields.io/badge/License-MIT-a3e635.svg)](./LICENSE)
[![Spec](https://img.shields.io/badge/Master%20Spec-v1.3-38bdf8.svg)](./docs/MASTER_SPEC_v1.3.txt)
[![Signatures](https://img.shields.io/badge/PQ%20Crypto-NIST%20FIPS%20204%20ML--DSA--65-818cf8.svg)](#cryptographic-guarantees)
[![Consensus](https://img.shields.io/badge/Consensus-Fair%20Launch%20CPU%20PoW-f59e0b.svg)](#monetary-policy)
[![Stack](https://img.shields.io/badge/Stack-Rust%20%7C%20TypeScript%20%7C%20Solidity-e2e8f0.svg)](#repository-structure)

[English](./README.md) · [Türkçe](./README.tr.md) · [Live Mainnet Explorer](https://labs.aifast.com.tr/explorer.php) · [Non-Custodial Web Wallet](https://labs.aifast.com.tr/wallet.php) · [Master Spec v1.3](./docs/MASTER_SPEC_v1.3.txt)

</div>

---

## Live Mainnet (`chain_id = 71400`)

- **Genesis Hash (Block `#0`):** `33f002e8dfc08230f10f2f0f57030045e6c820af4c6a71aaa3596fc0080649c7`
- **Public P2P Seed Node:** `185.254.31.55:19401`
- **Live Explorer:** https://labs.aifast.com.tr/explorer.php
- **Non-Custodial ML-DSA-65 Web Wallet:** https://labs.aifast.com.tr/wallet.php
- **Join as a CPU Miner:**
  ```bash
  ./takt-node --chain-id 71400 --bootnodes 185.254.31.55:19401 --data-dir ./takt-mainnet --mine --threads 2
  ```

---

## Overview

**Takt (`TAKT`)** is a 100% open-source, non-custodial, zero-premine **Post-Quantum Layer-1 digital currency** paired with an **HTTP `402 Payment Required` pay-per-chunk streaming micro-payment layer (`takt402` + `takt-mcp`)**.

Takt solves two structural problems at once:

1. **The Quantum Threat to Digital Money:** Legacy blockchains rely on ECDSA or Ed25519, both breakable by Shor's algorithm on fault-tolerant quantum computers. Takt enforces **NIST FIPS 204 (`ML-DSA-65`)** signatures and un-truncated **32-byte `SHA3-256` Bech32m addresses (`takt1...`)** from Block 0.
2. **The L1 Bottleneck for AI-to-AI Economies:** Autonomous AI agents pay per token, per inference chunk, or per tool call—not $20 invoices every 10 minutes. Takt opens **one** L1 channel, streams **thousands of chunks off-chain in `< 1 ms`** using a reverse `keccak_256` hash-chain, and closes on-chain in **one** transaction with an atomic unspent-change refund.

---

## Architecture

```mermaid
flowchart TB
    subgraph L3["Layer 3 — AI Agent Gateway (TypeScript / Node 22)"]
        MCP["takt-mcp (5 Official MCP Tools)"]
        HTTP402["takt402 HTTP 402 Middleware<br/>CPU DoS Cap · Idempotency Cache · 300s Window"]
    end

    subgraph L2["Layer 2 — Quantum-Safe Streaming Rail (TS & Solidity)"]
        HC["@takt/hashchain<br/>keccak_256^N Reverse Chain (< 1 ms/chunk)"]
        EVM["Base EVM Rail<br/>WrappedTakt (wTAKT) · TaktHashchainChannel.sol"]
    end

    subgraph L1["Layer 1 — Post-Quantum Blockchain (Rust)"]
        CORE["takt-core<br/>ML-DSA-65 (FIPS 204) · u128 State Machine · Canonical Wire"]
        NODE["takt-node<br/>TCP P2P Gossip · CPU PoW Miner · Sled DB · JSON-RPC 2.0"]
    end

    MCP --> HTTP402
    HTTP402 --> HC
    HC --> CORE
    HC --> EVM
    CORE --> NODE
```

---

## Cryptographic Guarantees

| Component | Standard / Implementation | Security Property |
|---|---|---|
| **L1 Signatures** | `NIST FIPS 204 (ML-DSA-65)` (`fips204` in Rust, `@noble/post-quantum` in TS) | Post-quantum lattice signatures (`1,952B` pubkey, `3,309B` sig), verified byte-for-byte across Rust & TS |
| **Addresses** | `"takt1" + Bech32m(SHA3-256(publicKey))` | Full **32-byte (256-bit)** digest — no 20-byte BHT collision truncation |
| **L2 Hash-Chains** | `keccak_256` (`@takt/hashchain`, `takt-core`, `TaktHashchainChannel.sol`) | 256-bit quantum preimage security + 1:1 native Base/EVM compatibility |
| **Canonical Signing** | `"TAKT1" \|\| chain_id (u64 BE) \|\| tx_type (u8) \|\| nonce (u64 BE) \|\| payload` | Raw 32B address hashes (never ASCII), cross-chain replay protection (`71401` testnet / `71400` mainnet) |
| **Governance** | Immutable code | **Zero premine · Zero admin keys · Zero blacklist · Zero pause** |

---

## Monetary Policy

All consensus math is strictly integer-only (`u128` in Rust / `bigint` in TypeScript — **zero floats**):

| Parameter | Value |
|---|---|
| **Ticker / Smallest Unit** | `TAKT` / `pulse` (`1 TAKT = 10^12 pulse`, 12 decimals) |
| **Consensus** | 100% Fair Launch Memory-Hard CPU Proof-of-Work (`0` premine) |
| **Target Block Time** | `20 seconds` (integer LWMA difficulty retargeting) |
| **Initial Block Reward** | `8 TAKT` (`8,000,000,000,000 pulse`) |
| **Halving Interval** | `6,307,200` blocks (~4 consensus years) |
| **Tail Emission Floor** | `0.3 TAKT / block` (`300,000,000,000 pulse`) — perpetual miner security budget |
| **Base Transaction Fee** | `0.0001 TAKT` (`100,000,000 pulse`) — **50% permanently burned**, 50% to miner |

---

## Repository Structure

```text
takt-protocol/
├── core/
│   ├── takt-core/               # Rust: FIPS 204 ML-DSA-65, u128 state machine, canonical codec, PoW
│   └── takt-node/               # Rust: P2P gossip, CPU PoW miner, Sled storage, JSON-RPC 2.0
├── contracts/
│   ├── WrappedTakt.sol          # 12-decimal wTAKT ERC-20 bridge token for Base / Uniswap DEXs
│   ├── TaktHashchainChannel.sol # Non-custodial EVM keccak256 L2 escrow (USDC & wTAKT)
│   └── MockERC20.sol            # Local EVM test token
├── packages/
│   ├── hashchain/               # @takt/hashchain — sub-ms keccak_256 pay-per-chunk generator/verifier
│   ├── contracts/               # @takt/contracts — solc compiler, typed ABIs, @ethereumjs/vm tests
│   ├── settlement-adapter/      # @takt/settlement-adapter — RealTaktL1Adapter, MockTaktL1, BaseUsdcAdapter
│   ├── takt402/                 # takt402 — HTTP 402 middleware (CPU DoS cap, idempotency, safety window)
│   └── takt-mcp/                # takt-mcp — Official Model Context Protocol server (5 tools)
├── apps/
│   ├── demo-provider-agent/     # Example AI provider API gated by takt402
│   └── demo-client-agent/       # 50-chunk AI-to-AI streaming payment demo
└── docs/
    ├── MASTER_SPEC_v1.3.txt     # Single source of truth specification
    └── LAUNCH_KIT.md            # Community launch templates
```

---

## Quick Start

### 1. Build & Test TypeScript + Base EVM Contracts

```bash
npm install
npm run build
npm test
npm run demo
```

### 2. Build & Test the Rust Post-Quantum L1 Core (Including Cross-Language TS ↔ Rust Vectors)

```bash
cd core
cargo test --release
cargo build --release --bin takt-node
```

### 3. Run a Local Mining / Full Node

```bash
./core/target/release/takt-node \
  --data-dir ./takt-testnet \
  --p2p-listen 0.0.0.0:19401 \
  --rpc-listen 127.0.0.1:19400 \
  --mine --threads 2
```

### 4. Run the Live 50-Chunk AI-to-AI Demo Against Your Rust Node

```bash
npx tsx scripts/live-l1-demo.mts
```

### 5. Deploy `WrappedTakt (wTAKT)` & `TaktHashchainChannel` to Base

```bash
BASE_RPC_URL=https://sepolia.base.org \
DEPLOYER_PRIVATE_KEY=0x... \
npm run deploy:base -w @takt/contracts
```

---

## MCP Tools (`takt-mcp`)

AI agents (Claude Desktop, Cursor, Antigravity, or custom MCP clients) can manage post-quantum wallets and pay HTTP 402 endpoints autonomously using 5 built-in tools:

- `takt_create_wallet` — Generates a non-custodial `ML-DSA-65` keypair & 32-byte `takt1...` address.
- `takt_get_balance` — Queries confirmed balance in `pulse` and `TAKT`.
- `takt_open_channel` — Locks deposit on L1 and generates an N-step `keccak_256` hash-chain.
- `takt_pay_and_fetch` — Pays `X-TAKT-Preimage` automatically upon `402 Payment Required` responses.
- `takt_close_channel` — Settles used steps on-chain with atomic change refund.

---

## License

Licensed under the [MIT License](./LICENSE).
