use thiserror::Error;

/// Errors returned by `takt-shield` operations.
#[derive(Debug, Error)]
pub enum ShieldError {
    #[error(
        "shielded pool is strictly isolated to testnet/sandbox; mainnet chain_id {0} is forbidden"
    )]
    MainnetForbidden(u64),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] takt_core::CryptoError),

    #[error("note memo exceeds maximum length ({len} > {max} bytes)")]
    MemoTooLarge { len: usize, max: usize },

    #[error("note commitment verification failed")]
    InvalidCommitment,

    #[error("merkle witness verification failed")]
    InvalidWitness,

    #[error("merkle anchor root is unknown or expired")]
    UnknownAnchor,

    #[error("double-spend detected: nullifier {0} has already been spent")]
    DoubleSpend(String),

    #[error("duplicate nullifier {0} within the same transaction")]
    DuplicateNullifierInTx(String),

    #[error("invalid ML-DSA-65 spend authorization signature")]
    InvalidSpendSignature,

    #[error("spender public key does not match note owner_pk_hash")]
    PublicKeyMismatch,

    #[error("shielded transfer must have at least one input")]
    EmptyInputs,

    #[error("shielded transfer must have at least one output")]
    EmptyOutputs,

    #[error("value conservation mismatch: inputs {inputs_pulse} != outputs {outputs_pulse}")]
    ValueMismatch {
        inputs_pulse: u128,
        outputs_pulse: u128,
    },

    #[error("integer arithmetic overflow or underflow")]
    ArithmeticOverflow,

    #[error(
        "insufficient transparent supply: available {available} pulse, requested {requested} pulse"
    )]
    InsufficientTransparentSupply { available: u128, requested: u128 },

    #[error("insufficient shielded pool supply: available {available} pulse, requested {requested} pulse")]
    InsufficientShieldedSupply { available: u128, requested: u128 },

    #[error("amount must be greater than zero")]
    ZeroAmount,

    #[error("commitment merkle tree has reached maximum capacity (2^{depth} leaves)")]
    TreeFull { depth: usize },

    #[error("leaf position {position} is out of bounds (leaf_count={leaf_count})")]
    PositionOutOfBounds { position: u64, leaf_count: u64 },

    #[error("reorg checkpoint not found for height {0}")]
    CheckpointNotFound(u64),

    #[error(
        "checkpoint height {requested} must be strictly greater than latest checkpoint {latest}"
    )]
    CheckpointHeightNotMonotonic { latest: u64, requested: u64 },

    #[error("supply conservation invariant violated (transparent + shielded + burned != minted)")]
    SupplyConservationViolated,

    #[error("invalid blinded value commitment")]
    InvalidValueCommitment,

    #[error("invalid or tampered confidential note ciphertext: {0}")]
    InvalidCiphertext(String),

    #[error("confidential note decryption failed (wrong viewing key or tampered MAC)")]
    DecryptionFailed,
}
