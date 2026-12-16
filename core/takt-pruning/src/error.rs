use thiserror::Error;

/// Errors returned by `takt-pruning` operations.
#[derive(Debug, Error)]
pub enum PruningError {
    #[error("state tree error: {0}")]
    StateTree(#[from] takt_state_tree::StateTreeError),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("snapshot chunk verification failed at index {index}: {reason}")]
    ChunkVerificationFailed { index: usize, reason: String },

    #[error("snapshot hash mismatch: expected {expected}, got {got}")]
    SnapshotHashMismatch { expected: String, got: String },

    #[error("state_root_v2 mismatch: expected {expected}, got {got}")]
    StateRootV2Mismatch { expected: String, got: String },

    #[error("smt_root_v2 mismatch: expected {expected}, got {got}")]
    SmtRootV2Mismatch { expected: String, got: String },

    #[error("L1 state_root mismatch: expected {expected}, got {got}")]
    L1StateRootMismatch { expected: String, got: String },

    #[error("chain context mismatch: {0}")]
    ChainContextMismatch(String),

    #[error("supply conservation violation: {0}")]
    ConservationViolation(String),

    #[error("difficulty history missing or invalid: {0}")]
    InvalidDifficultyHistory(String),

    #[error("pruning policy violation: {0}")]
    PolicyViolation(String),

    #[error("reorg recovery failed: {0}")]
    ReorgRecoveryFailed(String),

    #[error("atomic recovery failed: {0}")]
    AtomicRecoveryFailed(String),

    #[error("state unavailable at height {height}: {reason}")]
    StateUnavailable { height: u64, reason: String },

    #[error("witness update failed for {address}: {reason}")]
    WitnessUpdateFailed { address: String, reason: String },

    #[error("wallet backup error: {0}")]
    WalletBackup(String),

    #[error("RPC mutation/delete rejected for method '{0}': pruning RPC is strictly read-only")]
    RpcMutationRejected(String),

    #[error("invalid RPC params: {0}")]
    InvalidRpcParams(String),

    #[error("unknown RPC method: {0}")]
    UnknownRpcMethod(String),
}
