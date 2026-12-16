# TAKT Protocol Core 2.0 — Known Limitations & Implementation Classification

## Feature Classification Legend
- `IMPLEMENTED`: Production-structured code complete in repository.
- `TESTED`: Verified by automated debug and `--release` test suites.
- `EXPERIMENTAL`: Non-consensus, disabled on Mainnet (`71400`), sandbox/testnet gated.
- `PARTIAL`: Core interface/prototype complete, cryptographic or target backend pending.
- `BLOCKED`: Blocked on current build host toolchain/hardware limits.
- `NOT IMPLEMENTED`: Intentionally out of scope or deferred post-Core 2.0.

## 1. Module Status Matrix
| Module / Feature | Status | Honest Technical Scope |
|---|---|---|
| `takt-core::core2` Shared Interfaces | `IMPLEMENTED` / `TESTED` | Non-consensus shared types & traits; zero L1 consensus impact. |
| `takt-state-tree` Parallel SMT V2 | `IMPLEMENTED` / `TESTED` / `EXPERIMENTAL` | SHA3-256 `sparse-merkle-tree` (`0.6.1` trie), 64-shard `rayon` build, O(k) delta updates, undo reorg, checkpoint restart verify, 100k stress test passed. |
| `takt-light` Header Chain & Proof Verifier | `IMPLEMENTED` / `TESTED` / `EXPERIMENTAL` | PoW + cumulative-work fork-choice, local `HeaderTrustAnchor`, `CompactBlock`, single-thread helper, OS peak RAM measurement. |
| `takt-light` Android & WASM Compilation | `PARTIAL` / `BLOCKED` | Zero `std::fs`/OS-thread logic in core verifier; however `wasm32-unknown-unknown` & `aarch64-linux-android` rustup/NDK targets are not installed on this Windows host (`rustup target list --installed` -> `x86_64-pc-windows-gnu` only), and `takt-state-tree` pulls `rayon`. |
| `takt-shield` Confidentiality Prototype | `EXPERIMENTAL` / `PARTIAL` | Isolated non-mainnet pool, `NoteCommitment`, `NullifierSet`, Viewing vs Spending keys, ML-DSA-65 spend auth, depth-32 Merkle + reorg rollback, `ConfidentialCommitmentBackend` (SHA3-XOF Encrypt-then-MAC + binding `ValueCommitment`). **No ZK range/balance circuit (`IS_ZERO_KNOWLEDGE = false`).** |
| `takt-proof` Single-Payment Receipt | `IMPLEMENTED` / `TESTED` | ZIP-0311-inspired ML-DSA-65 receipt, selective disclosure, JSON/QR export, `SignatureValid`/`InclusionVerified`/`SettlementVerified`, canonical depth/window policy (`verify_with_tx_inclusion_policy`). |
| `takt-fold` Deterministic Transition Verifier | `IMPLEMENTED` / `TESTED` / `EXPERIMENTAL` | Verifies prior membership, ML-DSA-65 auth, nonce/balance, supply conservation, post root, 11-field binding (`IS_CRYPTOGRAPHIC_ZK_STARK = false`, `IS_RECURSIVE_STARK = false`). |
| `takt-fold` RISC Zero zkVM Guest ELF & Receipts | `PARTIAL` / `BLOCKED` | `risc0-guest/` source and `METHODS_IMAGE_ID_SPEC.md` complete; real ELF build & receipt generation **BLOCKED** on Windows (`rzup`, `cargo-risczero`, and `riscv32im-risc0-zkvm-elf` not installed; host ~4 GiB RAM). |
| `takt-pruning` Snapshots & Recovery | `IMPLEMENTED` / `TESTED` / `EXPERIMENTAL` | Deterministic snapshots, chunk SHA3-256 verification, `pruning_enabled = false`, `MAX_REORG_DEPTH = 20_000`, no 7-day auto-delete, atomic checkpoint recovery, `WitnessUpdater`, `EncryptedWalletBackup` (`birthday_height`). Trustless pruning **BLOCKED** until Phase 5 ZK-STARK proofs. |
| `takt-assets` TAKT-30 Native Assets | `IMPLEMENTED` / `TESTED` / `EXPERIMENTAL` | All 8 ops, integer checked math, ML-DSA-65 auth, replay protection, `TAKT`/`wTAKT` impersonation guard, `TAKT30_SMT_V1:BAL:` namespace, `takt30_*` RPCs, multi-asset shield trait (`MAINNET_CHAIN_ID` forbidden). |
| `takt-node` Testnet Experimental RPC Gate | `IMPLEMENTED` / `TESTED` / `EXPERIMENTAL` | Gated behind compile-time `testnet-experimental-rpc` (default OFF) + runtime `--experimental-core2-rpc` + `chain_id != 71400`. |
| `takt-economics` Emission & Stress Suite | `IMPLEMENTED` / `TESTED` | Simulates Models A..F across 8 durations, 180 stress/grid runs/model; live L1 constants untouched; Uniswap V3 ticks are synthetic assumptions (no live tick feed in repo). |
| `1,000,000` Account Single-Host Benchmark | `BLOCKED` | `100,000` account SMT benchmark passed cleanly (`84 ms` keygen, `555 ms` SMT); `1,000,000` in-memory SMT was not run on this 4 GiB RAM host to avoid host OS OOM swap instability. |
| Shielded Full ZK-SNARK/STARK Circuits | `NOT IMPLEMENTED` | Deferred until post-quantum folding/STARK circuit integration in Phase 5+ follow-up. |
