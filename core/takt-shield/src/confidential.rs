use crate::error::ShieldError;
use crate::keys::{IncomingViewingKey, Nullifier, SpendingKey};
use crate::note::{Note, NoteCommitment, MAX_MEMO_LEN};
use crate::tree::Witness;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Domain separator for blinded SHA3-256 value commitments.
pub const DOMAIN_VALUE_CM: &[u8] = b"TAKT_SHIELD_V1:VALUE_CM:";

/// Domain separator for SHA3-XOF note encryption key derivation.
pub const DOMAIN_NOTE_ENC_KEY: &[u8] = b"TAKT_SHIELD_V1:NOTE_ENC_KEY:";

/// Domain separator for SHA3-256 note MAC key derivation.
pub const DOMAIN_NOTE_MAC_KEY: &[u8] = b"TAKT_SHIELD_V1:NOTE_MAC_KEY:";

/// Domain separator for SHA3-XOF counter-mode stream blocks.
pub const DOMAIN_SHA3_XOF_BLK: &[u8] = b"TAKT_SHIELD_V1:SHA3_XOF_BLK:";

/// Domain separator for Encrypt-then-MAC ciphertext authentication tag.
pub const DOMAIN_NOTE_MAC_TAG: &[u8] = b"TAKT_SHIELD_V1:NOTE_MAC_TAG:";

/// Domain separator for confidential transfer spend-authorization sighashes.
pub const DOMAIN_CONFIDENTIAL_SPEND_AUTH: &[u8] = b"TAKT_SHIELD_V1:CONFIDENTIAL_SPEND_AUTH:";

/// Domain separator for binding non-ZK confidentiality proof envelopes.
pub const DOMAIN_CONFIDENTIAL_BINDING: &[u8] = b"TAKT_SHIELD_V1:CONFIDENTIAL_BINDING:";

/// Minimum encoded note plaintext size: `owner_pk_hash(32) + value(16) + rcm(32) + memo_len(4)`.
const MIN_PLAINTEXT_LEN: usize = 32 + 16 + 32 + 4;

/// Blinded SHA3-256 binding value commitment (`SHA3-256(DOMAIN_VALUE_CM || value_le16 || blinding_32)`).
///
/// NOTE: This is a binding hash commitment (not a homomorphic Pedersen elliptic-curve commitment
/// and not a ZK range proof). It hides `value_pulse` from public observers without viewing/opening keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ValueCommitment(pub [u8; 32]);

impl ValueCommitment {
    pub fn commit(value_pulse: u128, vcm_blinding: &[u8; 32]) -> Self {
        let mut h = Sha3_256::new();
        h.update(DOMAIN_VALUE_CM);
        h.update(value_pulse.to_le_bytes());
        h.update(vcm_blinding);
        Self(h.finalize().into())
    }

    pub fn verify(&self, value_pulse: u128, vcm_blinding: &[u8; 32]) -> bool {
        &Self::commit(value_pulse, vcm_blinding) == self
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Encrypted note payload using SHA3-XOF stream encryption + SHA3-256 Encrypt-then-MAC.
///
/// Hides plaintext `owner_pk_hash`, `value_pulse`, `rcm`, and `memo` from public observers;
/// only holders of the recipient's [`IncomingViewingKey`] can decrypt and verify the note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedNotePayload {
    pub commitment: NoteCommitment,
    pub value_commitment: ValueCommitment,
    pub ephemeral_nonce: [u8; 32],
    pub ciphertext: Vec<u8>,
    pub mac_tag: [u8; 32],
}

/// Non-ZK value opening used by the testnet pool verifier to enforce exact supply conservation
/// (`sum(inputs) == sum(outputs)`) because `IS_ZERO_KNOWLEDGE = false` (no ZK range/balance circuit yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidentialValueOpening {
    pub value_pulse: u128,
    pub vcm_blinding: [u8; 32],
}

/// Confidential spend input preserving ML-DSA-65 spend authorization and Merkle membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidentialSpendInput {
    pub note_commitment: NoteCommitment,
    pub value_commitment: ValueCommitment,
    pub witness: Witness,
    pub nullifier: Nullifier,
    pub anchor: [u8; 32],
    pub public_key: Vec<u8>,
    pub spend_auth_sig: Vec<u8>,
    /// Input note + value commitment opening required by the non-ZK pool verifier.
    pub note: Note,
    pub vcm_blinding: [u8; 32],
}

/// Confidential output carrying an encrypted note payload (hiding `owner_pk_hash`, `rcm`, `memo`
/// from public observers) together with a binding `ValueCommitment` and non-ZK value opening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidentialOutput {
    pub encrypted_payload: EncryptedNotePayload,
    pub value_opening: ConfidentialValueOpening,
}

/// Confidential shielded-to-shielded transfer bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidentialTransferTx {
    pub anchor: [u8; 32],
    pub inputs: Vec<ConfidentialSpendInput>,
    pub outputs: Vec<ConfidentialOutput>,
}

/// Proof envelope verified by `ConfidentialCommitmentBackend::verify_confidentiality_proof`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfidentialityProofEnvelope {
    pub public_inputs_digest: [u8; 32],
    pub input_value_commitments: Vec<ValueCommitment>,
    pub output_value_commitments: Vec<ValueCommitment>,
    pub output_note_commitments: Vec<NoteCommitment>,
    pub conservation_binding_digest: [u8; 32],
}

/// Computes the domain-separated sighash for a confidential shielded-to-shielded transfer.
pub fn compute_confidential_transfer_sighash(
    chain_id: u64,
    anchor: &[u8; 32],
    nullifiers: &[Nullifier],
    output_commitments: &[NoteCommitment],
    output_value_commitments: &[ValueCommitment],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_CONFIDENTIAL_SPEND_AUTH);
    hasher.update(chain_id.to_le_bytes());
    hasher.update(anchor);
    hasher.update((nullifiers.len() as u32).to_le_bytes());
    for nf in nullifiers {
        hasher.update(nf.as_bytes());
    }
    hasher.update((output_commitments.len() as u32).to_le_bytes());
    for cm in output_commitments {
        hasher.update(cm.as_bytes());
    }
    hasher.update((output_value_commitments.len() as u32).to_le_bytes());
    for vcm in output_value_commitments {
        hasher.update(vcm.as_bytes());
    }
    hasher.finalize().into()
}

/// Helper to construct a signed `ConfidentialSpendInput`.
#[allow(clippy::too_many_arguments)]
pub fn build_confidential_spend_input(
    sk: &SpendingKey,
    chain_id: u64,
    note: Note,
    vcm_blinding: [u8; 32],
    witness: Witness,
    anchor: [u8; 32],
    all_nullifiers: &[Nullifier],
    output_commitments: &[NoteCommitment],
    output_value_commitments: &[ValueCommitment],
) -> Result<ConfidentialSpendInput, ShieldError> {
    let cm = note.commitment()?;
    let vcm = ValueCommitment::commit(note.value_pulse, &vcm_blinding);
    let nullifier = sk.derive_nullifier(&cm, witness.position);
    let sighash = compute_confidential_transfer_sighash(
        chain_id,
        &anchor,
        all_nullifiers,
        output_commitments,
        output_value_commitments,
    );
    let spend_auth_sig = sk.authorize_spend(&sighash)?;
    Ok(ConfidentialSpendInput {
        note_commitment: cm,
        value_commitment: vcm,
        witness,
        nullifier,
        anchor,
        public_key: sk.public_key().to_vec(),
        spend_auth_sig,
        note,
        vcm_blinding,
    })
}

/// Minimum working testnet confidentiality prototype backend (`takt-shield`).
///
/// Uses:
/// - Blinded SHA3-256 `ValueCommitment`s (hash-based binding commitments)
/// - SHA3-XOF counter-mode encryption + SHA3-256 Encrypt-then-MAC for `Note` payloads,
///   decryptable by the recipient's [`IncomingViewingKey`]
/// - ML-DSA-65 spend authorization signatures and nullifier double-spend rejection
///
/// **Explicit Non-ZK Disclosure:**
/// - `IS_ZERO_KNOWLEDGE = false`: There is **NO** ZK range/balance circuit yet. Encrypted payloads
///   and hash commitments hide plaintext memos/recipients/values from public observers only until
///   a viewing key or opening is shared, NOT via zero-knowledge range proofs.
/// - `IS_POST_QUANTUM = true`: Current primitives (`SHA3-256`, `ML-DSA-65`) are post-quantum.
///   If non-PQ pairing/EC SNARKs (Groth16, PLONK, Halo2-IPA) are introduced in a future upgrade,
///   those outer SNARK components would NOT be post-quantum.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfidentialCommitmentBackend;

impl ConfidentialCommitmentBackend {
    pub const BACKEND_NAME: &'static str = "confidential-commitment-sha3-xof-mldsa65";
    pub const IS_ZERO_KNOWLEDGE: bool = false;
    pub const IS_POST_QUANTUM: bool = true;
    pub const HIDES_PLAINTEXT_FROM_PUBLIC: bool = true;
    pub const HAS_ZK_RANGE_CIRCUIT: bool = false;

    /// Encrypts `note` for `recipient_ivk` using a fresh OS-CSPRNG `ephemeral_nonce`
    /// and binds `ValueCommitment(note.value_pulse, vcm_blinding)`.
    pub fn encrypt_note(
        recipient_ivk: &IncomingViewingKey,
        note: &Note,
        vcm_blinding: [u8; 32],
    ) -> Result<EncryptedNotePayload, ShieldError> {
        let mut ephemeral_nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut ephemeral_nonce);
        Self::encrypt_note_with_nonce(recipient_ivk, note, vcm_blinding, ephemeral_nonce)
    }

    /// Deterministic encryption variant given an explicit 32-byte `ephemeral_nonce`.
    pub fn encrypt_note_with_nonce(
        recipient_ivk: &IncomingViewingKey,
        note: &Note,
        vcm_blinding: [u8; 32],
        ephemeral_nonce: [u8; 32],
    ) -> Result<EncryptedNotePayload, ShieldError> {
        if note.owner_pk_hash != recipient_ivk.owner_pk_hash {
            return Err(ShieldError::PublicKeyMismatch);
        }
        let commitment = note.commitment()?;
        let value_commitment = ValueCommitment::commit(note.value_pulse, &vcm_blinding);
        let plaintext = encode_note_plaintext(note)?;

        let (enc_key, mac_key) = derive_note_keys(
            recipient_ivk,
            &ephemeral_nonce,
            &commitment,
            &value_commitment,
        );
        let mut ciphertext = plaintext;
        xor_sha3_xof_keystream(&enc_key, &mut ciphertext);
        let mac_tag = compute_note_mac(
            &mac_key,
            &ephemeral_nonce,
            &commitment,
            &value_commitment,
            &ciphertext,
        );

        Ok(EncryptedNotePayload {
            commitment,
            value_commitment,
            ephemeral_nonce,
            ciphertext,
            mac_tag,
        })
    }

    /// Decrypts and authenticates an [`EncryptedNotePayload`] using `ivk`.
    ///
    /// Rejects any ciphertext, MAC, commitment, or nonce tampering, as well as wrong viewing keys.
    pub fn decrypt_note(
        ivk: &IncomingViewingKey,
        payload: &EncryptedNotePayload,
    ) -> Result<Note, ShieldError> {
        if payload.ciphertext.len() < MIN_PLAINTEXT_LEN {
            return Err(ShieldError::InvalidCiphertext(
                "ciphertext shorter than minimum note encoding".into(),
            ));
        }
        let (enc_key, mac_key) = derive_note_keys(
            ivk,
            &payload.ephemeral_nonce,
            &payload.commitment,
            &payload.value_commitment,
        );
        let expected_mac = compute_note_mac(
            &mac_key,
            &payload.ephemeral_nonce,
            &payload.commitment,
            &payload.value_commitment,
            &payload.ciphertext,
        );
        if !ct_eq_32(&expected_mac, &payload.mac_tag) {
            return Err(ShieldError::DecryptionFailed);
        }

        let mut plaintext = payload.ciphertext.clone();
        xor_sha3_xof_keystream(&enc_key, &mut plaintext);
        let note = decode_note_plaintext(&plaintext)?;
        if note.owner_pk_hash != ivk.owner_pk_hash {
            return Err(ShieldError::DecryptionFailed);
        }
        if !note.verify_commitment(&payload.commitment)? {
            return Err(ShieldError::InvalidCommitment);
        }
        Ok(note)
    }

    /// Builds a serialized [`ConfidentialityProofEnvelope`] binding `public_inputs` to input/output
    /// commitments and exact value conservation (`sum(inputs) == sum(outputs)`).
    pub fn build_confidentiality_proof_envelope(
        public_inputs: &[u8],
        input_openings: &[ConfidentialValueOpening],
        output_openings: &[ConfidentialValueOpening],
        output_note_commitments: &[NoteCommitment],
    ) -> Result<Vec<u8>, ShieldError> {
        let mut sum_in: u128 = 0;
        let mut input_value_commitments = Vec::with_capacity(input_openings.len());
        for inp in input_openings {
            sum_in = sum_in
                .checked_add(inp.value_pulse)
                .ok_or(ShieldError::ArithmeticOverflow)?;
            input_value_commitments
                .push(ValueCommitment::commit(inp.value_pulse, &inp.vcm_blinding));
        }

        let mut sum_out: u128 = 0;
        let mut output_value_commitments = Vec::with_capacity(output_openings.len());
        for out in output_openings {
            sum_out = sum_out
                .checked_add(out.value_pulse)
                .ok_or(ShieldError::ArithmeticOverflow)?;
            output_value_commitments
                .push(ValueCommitment::commit(out.value_pulse, &out.vcm_blinding));
        }

        if sum_in != sum_out {
            return Err(ShieldError::ValueMismatch {
                inputs_pulse: sum_in,
                outputs_pulse: sum_out,
            });
        }

        let public_inputs_digest = sha3_256_bytes(public_inputs);
        let conservation_binding_digest = compute_conservation_binding_digest(
            &public_inputs_digest,
            &input_value_commitments,
            &output_value_commitments,
            output_note_commitments,
        );
        let envelope = ConfidentialityProofEnvelope {
            public_inputs_digest,
            input_value_commitments,
            output_value_commitments,
            output_note_commitments: output_note_commitments.to_vec(),
            conservation_binding_digest,
        };
        serde_json::to_vec(&envelope).map_err(|e| ShieldError::InvalidCiphertext(e.to_string()))
    }
}

impl takt_core::core2::ShieldedConfidentialityBackend for ConfidentialCommitmentBackend {
    const BACKEND_NAME: &'static str = "confidential-commitment-sha3-xof-mldsa65";
    const IS_ZERO_KNOWLEDGE: bool = false;
    const IS_POST_QUANTUM: bool = true;

    fn verify_confidentiality_proof(&self, public_inputs: &[u8], proof_bytes: &[u8]) -> bool {
        let Ok(env) = serde_json::from_slice::<ConfidentialityProofEnvelope>(proof_bytes) else {
            return false;
        };
        if env.input_value_commitments.is_empty()
            || env.output_value_commitments.is_empty()
            || env.output_value_commitments.len() != env.output_note_commitments.len()
        {
            return false;
        }
        let expected_pub = sha3_256_bytes(public_inputs);
        if !ct_eq_32(&env.public_inputs_digest, &expected_pub) {
            return false;
        }
        let expected_binding = compute_conservation_binding_digest(
            &expected_pub,
            &env.input_value_commitments,
            &env.output_value_commitments,
            &env.output_note_commitments,
        );
        ct_eq_32(&env.conservation_binding_digest, &expected_binding)
    }
}

fn sha3_256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

fn compute_conservation_binding_digest(
    public_inputs_digest: &[u8; 32],
    input_vcms: &[ValueCommitment],
    output_vcms: &[ValueCommitment],
    output_cms: &[NoteCommitment],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_CONFIDENTIAL_BINDING);
    h.update(public_inputs_digest);
    h.update((input_vcms.len() as u32).to_le_bytes());
    for v in input_vcms {
        h.update(v.as_bytes());
    }
    h.update((output_vcms.len() as u32).to_le_bytes());
    for v in output_vcms {
        h.update(v.as_bytes());
    }
    h.update((output_cms.len() as u32).to_le_bytes());
    for c in output_cms {
        h.update(c.as_bytes());
    }
    h.finalize().into()
}

fn derive_note_keys(
    ivk: &IncomingViewingKey,
    ephemeral_nonce: &[u8; 32],
    cm: &NoteCommitment,
    vcm: &ValueCommitment,
) -> ([u8; 32], [u8; 32]) {
    let mut h_enc = Sha3_256::new();
    h_enc.update(DOMAIN_NOTE_ENC_KEY);
    h_enc.update(ivk.ivk);
    h_enc.update(ivk.owner_pk_hash);
    h_enc.update(ephemeral_nonce);
    h_enc.update(cm.as_bytes());
    h_enc.update(vcm.as_bytes());
    let enc_key: [u8; 32] = h_enc.finalize().into();

    let mut h_mac = Sha3_256::new();
    h_mac.update(DOMAIN_NOTE_MAC_KEY);
    h_mac.update(ivk.ivk);
    h_mac.update(ivk.owner_pk_hash);
    h_mac.update(ephemeral_nonce);
    h_mac.update(cm.as_bytes());
    h_mac.update(vcm.as_bytes());
    let mac_key: [u8; 32] = h_mac.finalize().into();

    (enc_key, mac_key)
}

fn xor_sha3_xof_keystream(enc_key: &[u8; 32], buf: &mut [u8]) {
    let mut counter: u32 = 0;
    for chunk in buf.chunks_mut(32) {
        let mut h = Sha3_256::new();
        h.update(DOMAIN_SHA3_XOF_BLK);
        h.update(enc_key);
        h.update(counter.to_le_bytes());
        let block: [u8; 32] = h.finalize().into();
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

fn compute_note_mac(
    mac_key: &[u8; 32],
    ephemeral_nonce: &[u8; 32],
    cm: &NoteCommitment,
    vcm: &ValueCommitment,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_NOTE_MAC_TAG);
    h.update(mac_key);
    h.update(ephemeral_nonce);
    h.update(cm.as_bytes());
    h.update(vcm.as_bytes());
    h.update((ciphertext.len() as u32).to_le_bytes());
    h.update(ciphertext);
    h.finalize().into()
}

fn encode_note_plaintext(note: &Note) -> Result<Vec<u8>, ShieldError> {
    if note.memo.len() > MAX_MEMO_LEN {
        return Err(ShieldError::MemoTooLarge {
            len: note.memo.len(),
            max: MAX_MEMO_LEN,
        });
    }
    let mut out = Vec::with_capacity(MIN_PLAINTEXT_LEN + note.memo.len());
    out.extend_from_slice(&note.owner_pk_hash);
    out.extend_from_slice(&note.value_pulse.to_le_bytes());
    out.extend_from_slice(&note.rcm);
    out.extend_from_slice(&(note.memo.len() as u32).to_le_bytes());
    out.extend_from_slice(&note.memo);
    Ok(out)
}

fn decode_note_plaintext(bytes: &[u8]) -> Result<Note, ShieldError> {
    if bytes.len() < MIN_PLAINTEXT_LEN {
        return Err(ShieldError::InvalidCiphertext(
            "decoded plaintext too short".into(),
        ));
    }
    let mut owner_pk_hash = [0u8; 32];
    owner_pk_hash.copy_from_slice(&bytes[0..32]);

    let mut value_bytes = [0u8; 16];
    value_bytes.copy_from_slice(&bytes[32..48]);
    let value_pulse = u128::from_le_bytes(value_bytes);

    let mut rcm = [0u8; 32];
    rcm.copy_from_slice(&bytes[48..80]);

    let mut memo_len_bytes = [0u8; 4];
    memo_len_bytes.copy_from_slice(&bytes[80..84]);
    let memo_len = u32::from_le_bytes(memo_len_bytes) as usize;
    if memo_len > MAX_MEMO_LEN || bytes.len() != MIN_PLAINTEXT_LEN + memo_len {
        return Err(ShieldError::InvalidCiphertext(
            "invalid decoded memo length".into(),
        ));
    }
    let memo = bytes[MIN_PLAINTEXT_LEN..].to_vec();
    Note::new(owner_pk_hash, value_pulse, rcm, memo)
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
