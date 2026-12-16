//! # `takt-pruning` — Phase 6 State Snapshots, Pruning Policy & Recovery (Core 2.0)
//!
//! Provides deterministic state snapshots, chunked SHA3-256 verification, `state_root_v2`
//! verification, conservation checks, reorg-safe pruning policies, atomic crash recovery,
//! SMT witness updates, encrypted wallet backups with `birthday_height`, and read-only RPCs.
//!
//! ## Security & Trust Boundaries
//! 1. **A valid snapshot hash alone does NOT prove historical transaction validity.**
//! 2. **Trustless pruning requires Phase 5 recursive validity proofs (`takt-fold`).**
//! 3. **Seed / recovery words alone cannot reconstruct shielded history**; users must retain
//!    an `EncryptedWalletBackup` or scan from `birthday_height`.

pub mod error;
pub mod policy;
pub mod recovery;
pub mod rpc;
pub mod snapshot;
pub mod wallet_backup;
pub mod witness;

pub use error::PruningError;
pub use policy::{
    DiskUsageStats, DryRunPruningReport, PruningPolicy, StateAvailability, StateAvailabilityStatus,
    DEFAULT_DIFFICULTY_HISTORY_WINDOW, MAX_REORG_DEPTH,
};
pub use recovery::{
    recover_or_cleanup, write_atomic_checkpoint, ArchiveResyncPlan, RecoveryCheckpoint,
    ReorgRecovery, RECOVERY_CHECKPOINT_VERSION,
};
pub use rpc::{dispatch_pruning_rpc, PruningRpcContext, SNAPSHOT_TRUST_NOTICE};
pub use snapshot::{
    ConservationReport, DifficultyHistoryEntry, SnapshotChunk, SnapshotManifest, SnapshotVerifier,
    StateSnapshot, DEFAULT_CHUNK_SIZE, SNAPSHOT_FORMAT_VERSION,
};
pub use takt_core::core2::NodeSyncMode;
pub use wallet_backup::{
    EncryptedWalletBackup, SHIELDED_HISTORY_BACKUP_NOTICE, WALLET_BACKUP_VERSION,
};
pub use witness::{UpdatedWitness, WitnessUpdater};
