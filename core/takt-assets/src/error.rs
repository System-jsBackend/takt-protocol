use thiserror::Error;

/// Errors returned by TAKT-30 native asset operations, SMT proofs, and RPC dispatch.
#[derive(Debug, Error)]
pub enum AssetError {
    #[error("mainnet chain_id ({0}) is rejected: TAKT-30 is experimental sandbox/testnet-only")]
    MainnetRejected(u64),

    #[error("chain_id mismatch: expected {expected}, got {got}")]
    ChainIdMismatch { expected: u64, got: u64 },

    #[error("invalid nonce for {address}: expected {expected}, got {got}")]
    InvalidNonce {
        address: String,
        expected: u64,
        got: u64,
    },

    #[error("invalid takt1 Bech32m address: {0}")]
    InvalidAddress(String),

    #[error("invalid ML-DSA-65 public key or signature")]
    InvalidSignature,

    #[error("signer public key does not match signer address {0}")]
    SignerPubkeyMismatch(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("reserved name or symbol impersonation rejected: {0}")]
    ReservedNameOrSymbol(String),

    #[error("invalid asset metadata: {0}")]
    InvalidMetadata(String),

    #[error("asset already exists: {0}")]
    AssetAlreadyExists(String),

    #[error("asset not found: {0}")]
    AssetNotFound(String),

    #[error("invalid amount: {0}")]
    InvalidAmount(String),

    #[error("unlimited mint policy is disabled by default")]
    UnlimitedMintDisabled,

    #[error("minting is disabled by FixedSupply policy")]
    MintingDisabledByPolicy,

    #[error("mint authority has been permanently renounced")]
    MintAuthorityRenounced,

    #[error("mint authority is already renounced")]
    MintAuthorityAlreadyRenounced,

    #[error("max supply exceeded: circulating {circulating} + amount {amount} > max {max_supply}")]
    MaxSupplyExceeded {
        circulating: u128,
        amount: u128,
        max_supply: u128,
    },

    #[error("burning is disabled by NonBurnable policy")]
    BurningDisabledByPolicy,

    #[error("insufficient asset balance: available {available}, required {required}")]
    InsufficientBalance { available: u128, required: u128 },

    #[error("insufficient allowance: available {available}, required {required}")]
    InsufficientAllowance { available: u128, required: u128 },

    #[error("integer arithmetic overflow or underflow")]
    ArithmeticOverflow,

    #[error("SMT proof error: {0}")]
    SmtError(String),

    #[error("RPC error ({code}): {message}")]
    RpcError { code: i64, message: String },
}
