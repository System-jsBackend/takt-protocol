# TAKT Protocol Core 2.0 — Release Readiness Decision

## Decision Summary
- **Mainnet (`MAINNET_CHAIN_ID = 71400`) Production Consensus / Core 2.0 Activation:** **NO-GO**
- **Isolated Testnet (`TESTNET_CHAIN_ID = 71401`, `--features testnet-experimental-rpc`) Release Candidate (`feat/core-2-release-candidate`):** **CONDITIONAL GO (Sandbox / Testnet Only)**

---

## Justification for `NO-GO` on Direct Mainnet Activation
1. **Unbuilt RISC Zero Guest ELF (`CRITICAL` — `BLOCKED` on Windows):** `core/takt-fold/risc0-guest` cannot be compiled or proven on this Windows host (`rzup`, `cargo-risczero`, `riscv32im-risc0-zkvm-elf` missing). `DeterministicTransitionBackend` is NOT a succinct/recursive STARK (`IS_CRYPTOGRAPHIC_ZK_STARK = false`).
2. **Non-ZK Confidentiality in `takt-shield` (`HIGH` — `PARTIAL`):** `ConfidentialCommitmentBackend` hides plaintext memos/values with SHA3-XOF + Encrypt-then-MAC, but `IS_ZERO_KNOWLEDGE = false` (no ZK range/balance circuit). Must remain strictly off Mainnet.
3. **Trustless Pruning Unproven (`HIGH` — `BLOCKED`):** Until Phase 5 recursive STARK validity proofs are active, a snapshot hash alone cannot prove historical validity without trusting the snapshot peer or archive re-sync.
4. **Cross-Target CI Unverified Locally (`MEDIUM` — `BLOCKED`):** Android (`aarch64-linux-android`) and WASM (`wasm32-unknown-unknown`) targets and Linux/WSL2 `cargo risczero build` must pass in CI.

## Justification for `CONDITIONAL GO` on Isolated Testnet
- **100% Deterministic Workspace Hygiene:** `cargo fmt --all -- --check` passed (`0` diffs), `cargo clippy --workspace --all-targets -- -D warnings` passed (`0` warnings), **70 / 70** unit/integration tests pass in Debug and Release, and all `131` external dependencies carry permissive licenses.
- **L1 & Mainnet Isolation Verified:** Live Mainnet consensus rules, Genesis, balances, emission, PoW, `wTAKT`, and bridge fees are untouched, and `NodeShared::from_config` + `rpc.rs` forcefully block experimental RPCs on `MAINNET_CHAIN_ID (71400)`.
- **10-Node Synthetic Testnet Verified:** Propagation, heaviest-chain partition reorg, atomic checkpoint crash recovery, V2 SMT parity, and restart recovery (`10 ms`) passed cleanly.
