use thiserror::Error;

/// Errors returned by `takt-light` header verification, fork choice, checkpointing,
/// compact block verification, and Merkle proof verification.
#[derive(Debug, Error)]
pub enum LightClientError {
    #[error("untrusted root source rejected: TrustedRootSource::UntrustedRpc cannot be used without explicit unsafe override")]
    UntrustedRootSource,

    #[error("wrong chain_id: expected {expected}, got {got}")]
    WrongChainId { expected: u64, got: u64 },

    #[error("unknown parent header: prev_hash={0}")]
    UnknownParent(String),

    #[error("invalid block height: expected {expected}, got {got}")]
    InvalidHeight { expected: u64, got: u64 },

    #[error("prev_hash mismatch: expected {expected}, got {got}")]
    PrevHashMismatch { expected: String, got: String },

    #[error("invalid difficulty: expected {expected}, got {got}")]
    InvalidDifficulty { expected: u64, got: u64 },

    #[error("PoW target not met for difficulty {difficulty}")]
    PowTargetNotMet { difficulty: u64 },

    #[error("invalid miner address: {0}")]
    InvalidMinerAddress(String),

    #[error("timestamp {timestamp} moved backwards (previous {previous})")]
    TimestampBackwards { timestamp: u64, previous: u64 },

    #[error("timestamp {timestamp} is below median-time-past {mtp}")]
    TimestampBelowMtp { timestamp: u64, mtp: u64 },

    #[error("timestamp {timestamp} exceeds max future drift (max allowed {max_allowed})")]
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },

    #[error("checkpoint anchor mismatch: {0}")]
    AnchorMismatch(String),

    #[error("invalid proof encoding or parameters: {0}")]
    InvalidProof(String),

    #[error("compact block verification failed: {0}")]
    InvalidCompactBlock(String),

    #[error("state tree error: {0}")]
    StateTree(#[from] takt_state_tree::StateTreeError),

    #[error("core wire error: {0}")]
    Wire(#[from] takt_core::wire::WireError),
}
