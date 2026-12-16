//! # `takt-proof` — Verifiable Single-Payment Receipts (Core 2.0 Phase 4)
//!
//! Inspired by Zcash ZIP-0311, `takt-proof` provides post-quantum (ML-DSA-65)
//! verifiable payment receipts with user-controlled selective disclosure,
//! JSON and QR export/import, and optional offline anchoring against an
//! independent `ExperimentalStateRootV2` (`Checkpoint`, `VerifiedHeaderChain`,
//! or `QuorumAttestation`).
//!
//! ## Provenance & Trust Model
//! - A [`PaymentProof`] proves **payment execution/delivery** to a recipient,
//!   **NOT** the economic source of funds.
//! - Verification **never** requires or includes the prover's spending key.
//! - `TrustedRootSource::UntrustedRpc` is explicitly rejected.

pub mod codec;
pub mod commitment;
pub mod error;
pub mod proof;

pub use codec::{CompactQrReceipt, QR_COMPACT_URI_PREFIX, QR_PART_URI_PREFIX, QR_URI_PREFIX};
pub use commitment::{
    canonical_signing_bytes, compute_memo_commitment, compute_sender_commitment,
    compute_timestamp_commitment, derive_blinding, CanonicalProofFields, DOMAIN_BLINDING_DERIVE,
    DOMAIN_MEMO_COMMIT, DOMAIN_SENDER_COMMIT, DOMAIN_TAKT_PROOF_V1, DOMAIN_TIMESTAMP_COMMIT,
    PAYMENT_PROOF_VERSION, PROVENANCE_DISCLAIMER,
};
pub use error::ProofError;
pub use proof::{
    DisclosurePolicy, PaymentProof, PaymentProofInput, PaymentVerificationReport, SettlementPolicy,
};
