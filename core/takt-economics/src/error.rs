//! Error types for the TAKT Phase 8 economic simulation engine.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EconomicsError {
    #[error("invalid scenario parameter: {0}")]
    InvalidParameter(String),

    #[error("consensus constant verification failed: {0}")]
    ConsensusVerificationFailed(String),

    #[error("bridge accounting invariant violated: wTAKT supply ({w_takt_pulse}) exceeds L1 locked bridge reserve ({bridge_reserve_pulse})")]
    BridgeReserveUndercollateralized {
        w_takt_pulse: u128,
        bridge_reserve_pulse: u128,
    },

    #[error("supply conservation invariant violated: {0}")]
    AccountingInvariantViolation(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, EconomicsError>;
