use crate::error::ShieldError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Domain separator for shielded note commitments.
pub const DOMAIN_NOTE_CM: &[u8] = b"TAKT_SHIELD_V1:NOTE_CM:";

/// Maximum allowed memo payload length in bytes.
pub const MAX_MEMO_LEN: usize = 512;

/// 32-byte SHA3-256 note commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NoteCommitment(pub [u8; 32]);

impl NoteCommitment {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Shielded note representing an owner's private value and commitment randomness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    /// SHA3-256 hash of the owner's ML-DSA-65 public key (`takt_core::crypto::sha3_256(&pk)`).
    pub owner_pk_hash: [u8; 32],
    /// Note value in `pulse` (`1 TAKT = 1_000_000_000_000 pulse`).
    pub value_pulse: u128,
    /// 256-bit commitment randomness (trapdoor).
    pub rcm: [u8; 32],
    /// Arbitrary bounded memo bytes (max `MAX_MEMO_LEN`).
    pub memo: Vec<u8>,
}

impl Note {
    /// Constructs a new `Note` with an explicit commitment randomness `rcm`.
    pub fn new(
        owner_pk_hash: [u8; 32],
        value_pulse: u128,
        rcm: [u8; 32],
        memo: Vec<u8>,
    ) -> Result<Self, ShieldError> {
        if memo.len() > MAX_MEMO_LEN {
            return Err(ShieldError::MemoTooLarge {
                len: memo.len(),
                max: MAX_MEMO_LEN,
            });
        }
        Ok(Self {
            owner_pk_hash,
            value_pulse,
            rcm,
            memo,
        })
    }

    /// Constructs a new `Note` with fresh OS-CSPRNG randomness `rcm`.
    pub fn with_random_rcm(
        owner_pk_hash: [u8; 32],
        value_pulse: u128,
        memo: Vec<u8>,
    ) -> Result<Self, ShieldError> {
        let mut rcm = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut rcm);
        Self::new(owner_pk_hash, value_pulse, rcm, memo)
    }

    /// Computes the domain-separated SHA3-256 `NoteCommitment`:
    /// `SHA3-256("TAKT_SHIELD_V1:NOTE_CM:" || owner_pk_hash || value_le16 || rcm || memo_len_le4 || memo)`
    pub fn commitment(&self) -> Result<NoteCommitment, ShieldError> {
        if self.memo.len() > MAX_MEMO_LEN {
            return Err(ShieldError::MemoTooLarge {
                len: self.memo.len(),
                max: MAX_MEMO_LEN,
            });
        }
        let mut hasher = Sha3_256::new();
        hasher.update(DOMAIN_NOTE_CM);
        hasher.update(self.owner_pk_hash);
        hasher.update(self.value_pulse.to_le_bytes());
        hasher.update(self.rcm);
        hasher.update((self.memo.len() as u32).to_le_bytes());
        hasher.update(&self.memo);
        Ok(NoteCommitment(hasher.finalize().into()))
    }

    /// Verifies that this note opens `expected` commitment.
    pub fn verify_commitment(&self, expected: &NoteCommitment) -> Result<bool, ShieldError> {
        Ok(&self.commitment()? == expected)
    }
}
