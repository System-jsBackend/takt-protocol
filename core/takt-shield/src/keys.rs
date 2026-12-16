use crate::error::ShieldError;
use crate::note::{Note, NoteCommitment};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::constants::ML_DSA_65_PK_LEN;
use takt_core::crypto::{
    generate_keypair_from_seed, generate_keypair_random, sha3_256, sign_message, TaktKeypair,
};

/// Domain separator for deriving the nullifier deriving key `nk` from `nsk`.
pub const DOMAIN_NK: &[u8] = b"TAKT_SHIELD_V1:NK:";

/// Domain separator for deriving `Nullifier` from `(nk, commitment, position)`.
pub const DOMAIN_NULLIFIER: &[u8] = b"TAKT_SHIELD_V1:NULLIFIER:";

/// Domain separator for deriving `IncomingViewingKey` (`ivk`).
pub const DOMAIN_IVK: &[u8] = b"TAKT_SHIELD_V1:IVK:";

/// Domain separator for deriving `OutgoingViewingKey` (`ovk`).
pub const DOMAIN_OVK: &[u8] = b"TAKT_SHIELD_V1:OVK:";

/// 32-byte deterministic nullifier preventing double-spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Nullifier(pub [u8; 32]);

impl Nullifier {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Derives a deterministic `Nullifier` from `(nk, commitment, position)` using
/// `SHA3-256("TAKT_SHIELD_V1:NULLIFIER:" || nk || commitment || position_le8)`.
pub fn derive_nullifier(nk: &[u8; 32], commitment: &NoteCommitment, position: u64) -> Nullifier {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_NULLIFIER);
    hasher.update(nk);
    hasher.update(commitment.as_bytes());
    hasher.update(position.to_le_bytes());
    Nullifier(hasher.finalize().into())
}

fn derive_nk(nsk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_NK);
    hasher.update(nsk);
    hasher.finalize().into()
}

fn derive_tagged_key(domain: &[u8], owner_pk_hash: &[u8; 32], nsk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(domain);
    hasher.update(owner_pk_hash);
    hasher.update(nsk);
    hasher.finalize().into()
}

/// Full spending authority for shielded notes.
///
/// Owns `nsk`/`nk` (nullifier keys) and an ML-DSA-65 keypair (`takt_core::crypto::TaktKeypair`).
/// Can derive `FullViewingKey` and `IncomingViewingKey`, compute nullifiers, and authorize spends.
#[derive(Clone)]
pub struct SpendingKey {
    nsk: [u8; 32],
    nk: [u8; 32],
    keypair: TaktKeypair,
}

impl SpendingKey {
    /// Generates a fresh random `SpendingKey` using OS CSPRNG.
    pub fn generate_random() -> Result<Self, ShieldError> {
        let mut nsk = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nsk);
        let nk = derive_nk(&nsk);
        let keypair = generate_keypair_random()?;
        Ok(Self { nsk, nk, keypair })
    }

    /// Deterministically derives a `SpendingKey` from a 32-byte master seed.
    pub fn from_seed(seed32: [u8; 32]) -> Result<Self, ShieldError> {
        let mut nsk_input = Vec::with_capacity(64);
        nsk_input.extend_from_slice(b"TAKT_SHIELD_V1:SEED_NSK:");
        nsk_input.extend_from_slice(&seed32);
        let nsk = sha3_256(&nsk_input);
        let nk = derive_nk(&nsk);

        let mut dsa_input = Vec::with_capacity(64);
        dsa_input.extend_from_slice(b"TAKT_SHIELD_V1:SEED_MLDSA:");
        dsa_input.extend_from_slice(&seed32);
        let dsa_seed = sha3_256(&dsa_input);
        let keypair = generate_keypair_from_seed(dsa_seed)?;

        Ok(Self { nsk, nk, keypair })
    }

    /// Returns the SHA3-256 hash of the owner's ML-DSA-65 public key.
    pub fn owner_pk_hash(&self) -> [u8; 32] {
        self.keypair.hash32
    }

    /// Returns the owner's ML-DSA-65 public key bytes.
    pub fn public_key(&self) -> &[u8; ML_DSA_65_PK_LEN] {
        &self.keypair.public_key
    }

    /// Returns the owner's `takt1...` Bech32m address.
    pub fn address(&self) -> &str {
        &self.keypair.address
    }

    /// Derives the `FullViewingKey` (which cannot forge nullifiers or sign spends).
    pub fn full_viewing_key(&self) -> FullViewingKey {
        let ivk = derive_tagged_key(DOMAIN_IVK, &self.keypair.hash32, &self.nsk);
        let ovk = derive_tagged_key(DOMAIN_OVK, &self.keypair.hash32, &self.nsk);
        FullViewingKey {
            owner_pk_hash: self.keypair.hash32,
            public_key: self.keypair.public_key.to_vec(),
            ivk,
            ovk,
        }
    }

    /// Derives the `IncomingViewingKey` (which cannot forge nullifiers or sign spends).
    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        let ivk = derive_tagged_key(DOMAIN_IVK, &self.keypair.hash32, &self.nsk);
        IncomingViewingKey {
            owner_pk_hash: self.keypair.hash32,
            ivk,
        }
    }

    /// Computes the deterministic `Nullifier` for a note at `position`.
    pub fn derive_nullifier(&self, commitment: &NoteCommitment, position: u64) -> Nullifier {
        derive_nullifier(&self.nk, commitment, position)
    }

    /// Produces an ML-DSA-65 spend authorization signature over `sighash`.
    pub fn authorize_spend(&self, sighash: &[u8; 32]) -> Result<Vec<u8>, ShieldError> {
        let sig = sign_message(sighash, &self.keypair.secret_key)?;
        Ok(sig.to_vec())
    }
}

/// Full viewing key capable of detecting/opening notes and verifying balances,
/// WITHOUT the ability to derive spend authorizations or forge nullifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FullViewingKey {
    pub owner_pk_hash: [u8; 32],
    pub public_key: Vec<u8>,
    pub ivk: [u8; 32],
    pub ovk: [u8; 32],
}

impl FullViewingKey {
    /// Derives the corresponding `IncomingViewingKey`.
    pub fn incoming_viewing_key(&self) -> IncomingViewingKey {
        IncomingViewingKey {
            owner_pk_hash: self.owner_pk_hash,
            ivk: self.ivk,
        }
    }

    /// Returns `true` if `note` is addressed to this viewing key's `owner_pk_hash`.
    pub fn can_detect(&self, note: &Note) -> bool {
        note.owner_pk_hash == self.owner_pk_hash
    }

    /// Verifies that `note` belongs to this viewing key and opens `expected_cm`.
    pub fn open_note(
        &self,
        note: &Note,
        expected_cm: &NoteCommitment,
    ) -> Result<bool, ShieldError> {
        if !self.can_detect(note) {
            return Ok(false);
        }
        note.verify_commitment(expected_cm)
    }

    /// Computes the total balance in `pulse` across all `notes` owned by this viewing key.
    pub fn verify_balance<'a>(
        &self,
        notes: impl IntoIterator<Item = &'a Note>,
    ) -> Result<u128, ShieldError> {
        let mut total: u128 = 0;
        for note in notes {
            if self.can_detect(note) {
                total = total
                    .checked_add(note.value_pulse)
                    .ok_or(ShieldError::ArithmeticOverflow)?;
            }
        }
        Ok(total)
    }

    /// Decrypts and authenticates an [`crate::confidential::EncryptedNotePayload`] using this viewing key.
    pub fn decrypt_note(
        &self,
        encrypted: &crate::confidential::EncryptedNotePayload,
    ) -> Result<Note, ShieldError> {
        self.incoming_viewing_key().decrypt_note(encrypted)
    }
}

/// Incoming viewing key capable of detecting/opening incoming notes and verifying balances,
/// WITHOUT the ability to derive spend authorizations or forge nullifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingViewingKey {
    pub owner_pk_hash: [u8; 32],
    pub ivk: [u8; 32],
}

impl IncomingViewingKey {
    /// Returns `true` if `note` is addressed to this viewing key's `owner_pk_hash`.
    pub fn can_detect(&self, note: &Note) -> bool {
        note.owner_pk_hash == self.owner_pk_hash
    }

    /// Verifies that `note` belongs to this viewing key and opens `expected_cm`.
    pub fn open_note(
        &self,
        note: &Note,
        expected_cm: &NoteCommitment,
    ) -> Result<bool, ShieldError> {
        if !self.can_detect(note) {
            return Ok(false);
        }
        note.verify_commitment(expected_cm)
    }

    /// Computes the total balance in `pulse` across all `notes` owned by this viewing key.
    pub fn verify_balance<'a>(
        &self,
        notes: impl IntoIterator<Item = &'a Note>,
    ) -> Result<u128, ShieldError> {
        let mut total: u128 = 0;
        for note in notes {
            if self.can_detect(note) {
                total = total
                    .checked_add(note.value_pulse)
                    .ok_or(ShieldError::ArithmeticOverflow)?;
            }
        }
        Ok(total)
    }

    /// Decrypts and authenticates an [`crate::confidential::EncryptedNotePayload`] using this viewing key.
    pub fn decrypt_note(
        &self,
        encrypted: &crate::confidential::EncryptedNotePayload,
    ) -> Result<Note, ShieldError> {
        crate::confidential::ConfidentialCommitmentBackend::decrypt_note(self, encrypted)
    }
}
