# TAKT Protocol Core 2.0 — Progress Tracker

## Group A (Completed + Hardened)
- **Phase 1 (`core/takt-state-tree`)**: `feat/core-2-state-tree` (`a10fd9e`) — Sparse Merkle Tree (`0.6.1` trie), parallel rayon build, incremental deltas, reorg rollback, startup verification, experimental V2 RPCs.
- **Phase 2 (`core/takt-light`)**: `feat/core-2-light` (`1bc1586`) — Header chain PoW & cumulative work fork-choice, checkpoint trust anchor, compact block verification, local trust source determination (`verify_account_proof_local_trust`).
- **Phase 3 (`core/takt-shield`)**: `feat/core-2-shield` (`181ce05`) — Testnet-only shielded pool prototype, `NoteCommitment`, `NullifierSet`, `ViewingKey` vs `SpendingKey`, depth-32 incremental Merkle tree with reorg rollback, `TransparentPrototypeBackend` (`IS_ZERO_KNOWLEDGE = false` explicitly disclosed).
- **Phase 4 (`core/takt-proof`)**: `feat/core-2-proof` (`92676a8`) — ZIP-0311-inspired ML-DSA-65 payment receipts, selective disclosure, JSON & QR codecs, multi-stage `SignatureValid` / `InclusionVerified` / `SettlementVerified` verification (`verify_with_tx_inclusion`).
- **Quality**: 4 pre-existing `takt-node` Clippy warnings fixed; shared Group B interfaces added to `takt-core::core2`.

## Group B (Completed — `feat/core-2-group-b-integration`)
- [x] **Phase 5 (`core/takt-fold`)**: `feat/core-2-fold` (`b364d0f`) — `ProofBackend`, 11-field `TransitionPublicInputs`, `DeterministicTransitionBackend` (`IS_CRYPTOGRAPHIC_ZK_STARK = false`), `Risc0AdapterConfig` (production-disabled, `RISC0_DEV_MODE` rejected in prod), 1/10/100 tx benchmarks.
- [x] **Phase 6 (`core/takt-pruning`)**: `feat/core-2-pruning` (`1d7a27f`) — `NodeSyncMode` (`Archive`/`Full`/`Pruned`/`Light`), `StateSnapshot` + `SnapshotManifest` + chunk verification, `PruningPolicy` (`pruning_enabled = false`, `MAX_REORG_DEPTH`, no 7-day auto-delete), `ReorgRecovery`, atomic checkpoint recovery, `WitnessUpdater`, `EncryptedWalletBackup` (`birthday_height`), dry-run pruning report, read-only experimental RPC dispatcher.
- [x] **Phase 7 (`core/takt-assets`)**: `feat/core-2-assets` (`648d8e9`) — TAKT-30 native asset standard (8 ops, integer checked math, ML-DSA-65 + replay protection, `TAKT`/`wTAKT` impersonation protection, separate SMT namespace `TAKT30_SMT_V1:BAL:`, `MultiAssetShieldInterface`, 8 `takt30_*` RPCs, `docs/TAKT-30-SPEC.md`).
- [x] **Integration (`feat/core-2-group-b-integration`)**: Merged all 3 branches, wired into `core/Cargo.toml`, passed `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (58/58), `cargo test --workspace --release` (58/58), 100k stress test, and license audit (131 external crates, 100% permissive).
