# Contributing to Takt

## Setup
- Node.js **22+** (npm workspaces)
- Rust **1.80+** (`rustup`), C toolchain for your OS (Windows: MinGW-w64; Linux: build-essential)

```bash
npm install
npm run build
npm test                 # TS packages + contracts
cd core && cargo test --release
cargo build --release --bin takt-node
```

## Repository layout
- `core/takt-core` — Rust state machine, consensus, crypto, PoW, wire format
- `core/takt-node` — miner loop, P2P (TCP JSON frames), JSON-RPC, sled storage
- `contracts/` — Base EVM contracts (WrappedTakt, TaktHashchainChannel, MockERC20)
- `packages/` — hashchain, takt402, takt-mcp, settlement-adapter, contracts tooling
- `apps/` — demo provider/client agents
- `scripts/` — deploy/verification/demo scripts
- `docs/` — MASTER_SPEC (single source of truth)

## Rules
1. **Consensus changes require tests.** Any change in `state.rs`/`pow.rs` must come with a regression test and a spec update (`docs/MASTER_SPEC_v1.3.txt`).
2. **No secrets in the repo.** Private keys, seeds, API keys never go into code, scripts, or commits.
3. **Byte-for-byte compatibility.** Rust ↔ TypeScript encoders must stay identical (`core/takt-core/testdata/v1_3_vectors.json`).
4. **Integer-only consensus math.** No floats in reward/difficulty/fee paths.
5. **Small, focused PRs.** Describe the problem, the fix, and how you tested it.

## Before you open a PR
- [ ] `cargo test --release` passes
- [ ] `npm test` passes
- [ ] New behavior is documented (README/spec)
- [ ] No unrelated formatting churn

## Security
See `SECURITY.md` for private reporting.
