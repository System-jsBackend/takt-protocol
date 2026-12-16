use crate::error::ProofError;
use sha3::{Digest, Sha3_256};

/// Current supported `PaymentProof` format version.
pub const PAYMENT_PROOF_VERSION: u8 = 1;

/// Domain separation prefix for canonical ML-DSA-65 proof signatures.
pub const DOMAIN_TAKT_PROOF_V1: &[u8] = b"TAKT_PROOF_V1:";

/// Domain separation prefix for sender selective-disclosure commitments.
pub const DOMAIN_SENDER_COMMIT: &[u8] = b"TAKT_PROOF_SENDER_V1:";

/// Domain separation prefix for memo selective-disclosure commitments.
pub const DOMAIN_MEMO_COMMIT: &[u8] = b"TAKT_PROOF_MEMO_V1:";

/// Domain separation prefix for timestamp selective-disclosure commitments.
pub const DOMAIN_TIMESTAMP_COMMIT: &[u8] = b"TAKT_PROOF_TS_V1:";

/// Domain separation prefix for deterministic blinding derivation.
pub const DOMAIN_BLINDING_DERIVE: &[u8] = b"TAKT_PROOF_BLINDING_V1:";

/// Explicit provenance disclaimer required on every `PaymentProof`.
///
/// A payment proof proves **payment execution/delivery** to the recipient in the
/// committed block/state root; it does **NOT** prove the economic source of funds.
pub const PROVENANCE_DISCLAIMER: &str = "PROVENANCE DISCLAIMER: A Takt PaymentProof cryptographically proves payment execution and delivery to the specified recipient; it does NOT prove the economic source or origin of funds.";

/// Computes the domain-separated commitment for a sender address.
pub fn compute_sender_commitment(sender_hash32: &[u8; 32], blinding: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_SENDER_COMMIT);
    h.update(sender_hash32);
    h.update(blinding);
    h.finalize().into()
}

/// Computes the domain-separated commitment for an optional memo.
///
/// Uses a 1-byte presence tag (`0` for `None`, `1` for `Some`) followed by
/// `u32` little-endian byte length and UTF-8 bytes when present.
pub fn compute_memo_commitment(memo: Option<&str>, blinding: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_MEMO_COMMIT);
    match memo {
        Some(text) => {
            h.update([1u8]);
            let bytes = text.as_bytes();
            h.update((bytes.len() as u32).to_le_bytes());
            h.update(bytes);
        }
        None => {
            h.update([0u8]);
            h.update(0u32.to_le_bytes());
        }
    }
    h.update(blinding);
    h.finalize().into()
}

/// Computes the domain-separated commitment for a block/payment timestamp.
pub fn compute_timestamp_commitment(timestamp: u64, blinding: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_TIMESTAMP_COMMIT);
    h.update(timestamp.to_le_bytes());
    h.update(blinding);
    h.finalize().into()
}

/// Derives a deterministic 32-byte blinding factor from a caller-supplied secret seed,
/// domain label, and transaction ID.
///
/// Production callers should use a fresh CSPRNG 32-byte blinding or a wallet-secret-derived
/// blinding so redacted fields cannot be guessed by brute force.
pub fn derive_blinding(seed: &[u8; 32], label: &[u8], tx_id: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_BLINDING_DERIVE);
    h.update(seed);
    h.update((label.len() as u32).to_le_bytes());
    h.update(label);
    h.update(tx_id);
    h.finalize().into()
}

/// All fixed-width fields bound into the `TAKT_PROOF_V1:` canonical signing payload.
#[derive(Debug, Clone, Copy)]
pub struct CanonicalProofFields {
    pub version: u8,
    pub chain_id: u64,
    pub tx_id: [u8; 32],
    pub recipient_hash32: [u8; 32],
    pub amount_pulse: u128,
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub tx_root: [u8; 32],
    pub state_root_v2: [u8; 32],
    pub sender_commitment: [u8; 32],
    pub memo_commitment: [u8; 32],
    pub timestamp_commitment: [u8; 32],
}

/// Serializes the domain-separated `TAKT_PROOF_V1:` canonical bytes signed by ML-DSA-65.
pub fn canonical_signing_bytes(fields: &CanonicalProofFields) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN_TAKT_PROOF_V1.len() + 1 + 8 + 16 + 8 + 32 * 8);
    out.extend_from_slice(DOMAIN_TAKT_PROOF_V1);
    out.push(fields.version);
    out.extend_from_slice(&fields.chain_id.to_le_bytes());
    out.extend_from_slice(&fields.tx_id);
    out.extend_from_slice(&fields.recipient_hash32);
    out.extend_from_slice(&fields.amount_pulse.to_le_bytes());
    out.extend_from_slice(&fields.block_height.to_le_bytes());
    out.extend_from_slice(&fields.block_hash);
    out.extend_from_slice(&fields.tx_root);
    out.extend_from_slice(&fields.state_root_v2);
    out.extend_from_slice(&fields.sender_commitment);
    out.extend_from_slice(&fields.memo_commitment);
    out.extend_from_slice(&fields.timestamp_commitment);
    out
}

/// Decodes a 64-character hex string (with optional `0x` prefix) into `[u8; 32]`.
pub fn decode_hex_32(field: &'static str, raw: &str) -> Result<[u8; 32], ProofError> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let bytes = hex::decode(clean).map_err(|e| ProofError::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| ProofError::InvalidHex {
            field,
            reason: format!("expected 32 bytes, got {}", v.len()),
        })
}

/// Decodes a variable-length hex string into `Vec<u8>`.
pub fn decode_hex_vec(field: &'static str, raw: &str) -> Result<Vec<u8>, ProofError> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    hex::decode(clean).map_err(|e| ProofError::InvalidHex {
        field,
        reason: e.to_string(),
    })
}
