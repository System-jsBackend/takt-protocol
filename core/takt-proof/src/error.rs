use thiserror::Error;

/// Errors returned while constructing, encoding, decoding, or verifying a Takt Payment Proof.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("unsupported payment proof version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid or missing field '{0}'")]
    InvalidField(&'static str),

    #[error("invalid hex encoding for '{field}': {reason}")]
    InvalidHex { field: &'static str, reason: String },

    #[error("invalid takt1 Bech32m address: {0}")]
    InvalidAddress(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("state tree proof error: {0}")]
    StateTree(String),

    #[error("untrusted root source: UntrustedRpc cannot be used as an offline trust anchor")]
    UntrustedRootSource,

    #[error("network mismatch: expected chain_id {expected}, got {actual}")]
    NetworkMismatch { expected: u64, actual: u64 },

    #[error("recipient mismatch: expected {expected}, got {actual}")]
    RecipientMismatch { expected: String, actual: String },

    #[error("trusted state root anchor does not match proof block/state commitment")]
    RootAnchorMismatch,

    #[error("invalid ML-DSA-65 signature")]
    InvalidSignature,

    #[error("selective disclosure commitment mismatch for '{0}'")]
    CommitmentMismatch(&'static str),

    #[error("JSON serialization error: {0}")]
    Serialization(String),

    #[error("QR encoding error: {0}")]
    QrEncoding(String),

    #[error("QR decoding error: {0}")]
    QrDecoding(String),
}
