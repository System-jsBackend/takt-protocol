# TAKT Protocol Core 2.0 — Progress Tracker

## Group A (Completed + Hardened)
- **Phase 1 (`core/takt-state-tree`)**: `feat/core-2-state-tree` (`a10fd9e`) — Sparse Merkle Tree (`0.6.1` trie), parallel rayon build, incremental deltas, reorg rollback, startup verification, experimental V2 RPCs.
- **Phase 2 (`core/takt-light`)**: `feat/core-2-light` (`1bc1586`) — Header chain PoW & cumulative work fork-choice, checkpoint trust anchor, compact block verification, local trust source determination (`verify_account_proof_local_trust`).
- **Phase 3 (`core/takt-shield`)**: `feat/core-2-shield` (`181ce05`) — Testnet-only shielded pool prototype, `NoteCommitment`, `NullifierSet`, `ViewingKey` vs `SpendingKey`, depth-32 incremental Merkle tree with reorg rollback, `TransparentPrototypeBackend` (`IS_ZERO_KNOWLEDGE = false` explicitly disclosed).
- **Phase 4 (`core/takt-proof`)**: `feat/core-2-proof` (`92676a8`) — ZIP-0311-inspired ML-DSA-65 payment receipts, selective disclosure, JSON & QR codecs, multi-stage `SignatureValid` / `InclusionVerified` / `SettlementVerified` verification (`verify_with_tx_inclusion`).
- **Quality**: 4 pre-existing `takt-node` Clippy warnings fixed; shared Group B interfaces added to `takt-core::core2`.

## Group B (In Progress)
- [ ] **Phase 5 (`core/takt-fold`)**: `feat/core-2-fold` — Recursive proofs & state validation (`ProofBackend`, RISC Zero / deterministic prototype, benchmarks).
- [ ] **Phase 6 (`core/takt-pruning`)**: `feat/core-2-pruning` — Node sync modes (`Archive`/`Full`/`Pruned`/`Light`), deterministic snapshots, reorg undo, atomic recovery, experimental RPCs.
- [ ] **Phase 7 (`core/takt-assets`)**: `feat/core-2-assets` — TAKT-30 native asset standard, SMT namespace, multi-asset shield interface, experimental RPCs, `docs/TAKT-30-SPEC.md`.
- [ ] **Integration (`feat/core-2-group-b-integration`)**: Merge all 3 branches, run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo test --workspace --release`, license audit, benchmarks, push to GitHub.
