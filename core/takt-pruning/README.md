# `takt-pruning` — Phase 6 State Snapshots, Pruning & Recovery (Core 2.0)

Experimental Core 2.0 crate implementing deterministic state snapshots, chunked SHA3-256 verification, `state_root_v2` verification, supply conservation checks, reorg-safe pruning policies, atomic crash recovery, SMT witness updates, encrypted wallet backups with `birthday_height`, and a strictly read-only RPC dispatcher.

## Critical Security & Trust Disclaimers

1. **A valid snapshot hash alone does NOT prove historical transaction validity.**
   A `SnapshotManifest` and `snapshot_hash_hex` only commit to the serialized post-execution state at a given block height. Verifying chunk hashes, `state_root`, `state_root_v2`, and supply conservation proves internal consistency of the snapshot, **not** that every historical transaction leading to that state was valid.
2. **Trustless pruning requires Phase 5 real proofs.**
   Until Phase 5 (`takt-fold`) recursive validity proofs are integrated and verified from genesis, syncing from a pruned snapshot requires trusting the snapshot's provenance (e.g., an independent header chain with PoW cumulative work or a trusted checkpoint).
3. **Seed / recovery words alone cannot reconstruct shielded history.**
   Shielded notes, memos, and private transaction history (`takt-shield`) cannot be derived solely from transparent L1 seed/recovery words without scanning or restoring metadata. Users **must** retain an `EncryptedWalletBackup` (with `birthday_height`) or scan the chain starting from `birthday_height` to recover shielded funds and history.

## Pruning Policy Invariants

- **`pruning_enabled: false` by default** (`NodeSyncMode::Full`).
- **`MAX_REORG_DEPTH` (20,000 blocks) is always respected**: blocks and `UndoEntry` reorg frames within `MAX_REORG_DEPTH` of the tip are never pruned.
- **No 7-day auto-delete rule**: wall-clock / time-based deletion is explicitly forbidden and rejected by `PruningPolicy::validate()`.
- **Difficulty & MTP history retention**: LWMA and Median-Time-Past history (`recent_timestamps` / `difficulty_history`) is retained across pruning boundaries.

## Read-Only RPC Endpoints (`dispatch_pruning_rpc`)

- `takt_getSnapshotInfo`
- `takt_getSnapshotManifest`
- `takt_getSnapshotChunk`
- `takt_verifySnapshot`
- `takt_getPruningStatus`
- `takt_getRecoveryStatus`

Any external RPC mutation or delete attempt (e.g., `takt_prune*`, `takt_delete*`, `takt_set*`, `takt_restore*`, `takt_commit*`) is explicitly rejected with `PruningError::RpcMutationRejected`.
