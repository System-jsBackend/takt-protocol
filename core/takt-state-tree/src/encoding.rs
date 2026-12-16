use crate::hasher::sha3_256_tagged;
use sparse_merkle_tree::H256;
use takt_core::{address_to_hash32, AccountState, ChannelState, ChannelStatus};
use thiserror::Error;

/// Distinct domain separation tags so accounts, payment channels, and supply totals can never collide.
pub const TAG_ACCOUNT_KEY: &[u8] = b"TAKT_SMT_V2:ACCT_KEY:";
pub const TAG_ACCOUNT_VAL: &[u8] = b"TAKT_SMT_V2:ACCT_VAL:";
pub const TAG_CHANNEL_KEY: &[u8] = b"TAKT_SMT_V2:CHAN_KEY:";
pub const TAG_CHANNEL_VAL: &[u8] = b"TAKT_SMT_V2:CHAN_VAL:";
pub const TAG_STATE_COMMITMENT_V2: &[u8] = b"TAKT_SMT_V2:STATE_COMMIT:";

#[derive(Debug, Error)]
pub enum StateTreeError {
    #[error("invalid takt1 address: {0}")]
    InvalidAddress(String),
    #[error("invalid channel id '{0}': {1}")]
    InvalidChannelId(String, String),
    #[error("sparse merkle tree error: {0}")]
    Smt(String),
    #[error("invalid proof hex or encoding: {0}")]
    InvalidProof(String),
    #[error("state tree verification mismatch on load: {0}")]
    StartupVerificationFailed(String),
    #[error("rollback height {target} invalid for current tree height {current}")]
    InvalidRollback { current: u64, target: u64 },
}

/// Derives a deterministic 256-bit SMT leaf key from a canonical 32-byte address hash.
#[inline]
pub fn account_key_from_hash32(hash32: &[u8; 32]) -> H256 {
    H256::from(sha3_256_tagged(TAG_ACCOUNT_KEY, hash32))
}

/// Derives a deterministic 256-bit SMT leaf key from a `takt1...` Bech32m address.
pub fn account_key(address: &str) -> Result<H256, StateTreeError> {
    let h32 =
        address_to_hash32(address).map_err(|e| StateTreeError::InvalidAddress(e.to_string()))?;
    Ok(account_key_from_hash32(&h32))
}

/// Canonical fixed-width 24-byte big-endian binary encoding of an account leaf:
/// `[0..16] = balance_pulse.to_be_bytes()`, `[16..24] = nonce.to_be_bytes()`.
#[inline]
pub fn encode_account_binary(balance_pulse: u128, nonce: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..16].copy_from_slice(&balance_pulse.to_be_bytes());
    out[16..24].copy_from_slice(&nonce.to_be_bytes());
    out
}

/// Decodes a 24-byte fixed binary account leaf back into `(balance_pulse, nonce)`.
#[inline]
pub fn decode_account_binary(bytes: &[u8; 24]) -> (u128, u64) {
    let mut bal_bytes = [0u8; 16];
    let mut nonce_bytes = [0u8; 8];
    bal_bytes.copy_from_slice(&bytes[0..16]);
    nonce_bytes.copy_from_slice(&bytes[16..24]);
    (
        u128::from_be_bytes(bal_bytes),
        u64::from_be_bytes(nonce_bytes),
    )
}

/// Computes the SMT leaf commitment for an account.
/// An empty/absent account (`balance_pulse == 0 && nonce == 0`) maps to `H256::zero()`
/// so Sparse Merkle Tree non-membership proofs directly attest to absence / zero state.
#[inline]
pub fn account_leaf_value(balance_pulse: u128, nonce: u64) -> H256 {
    if balance_pulse == 0 && nonce == 0 {
        return H256::zero();
    }
    let encoded = encode_account_binary(balance_pulse, nonce);
    H256::from(sha3_256_tagged(TAG_ACCOUNT_VAL, &encoded))
}

#[inline]
pub fn account_state_leaf_value(account: Option<&AccountState>) -> H256 {
    match account {
        Some(a) => account_leaf_value(a.balance_pulse, a.nonce),
        None => H256::zero(),
    }
}

/// Derives a deterministic 256-bit SMT leaf key for a payment channel (`TAKT_SMT_V2:CHAN_KEY:`).
pub fn channel_key(channel_id: &str) -> H256 {
    let clean = channel_id
        .trim()
        .strip_prefix("0x")
        .unwrap_or(channel_id.trim())
        .to_lowercase();
    H256::from(sha3_256_tagged(TAG_CHANNEL_KEY, clean.as_bytes()))
}

/// Encodes all fields of `ChannelState` in canonical fixed-order binary form.
pub fn encode_channel_binary(ch: &ChannelState) -> Result<Vec<u8>, StateTreeError> {
    let sender_h32 = address_to_hash32(&ch.sender)
        .map_err(|e| StateTreeError::InvalidChannelId(ch.channel_id.clone(), e.to_string()))?;
    let recipient_h32 = address_to_hash32(&ch.recipient)
        .map_err(|e| StateTreeError::InvalidChannelId(ch.channel_id.clone(), e.to_string()))?;
    let root_bytes = hex::decode(
        ch.root_hash_hex
            .strip_prefix("0x")
            .unwrap_or(&ch.root_hash_hex),
    )
    .map_err(|e| StateTreeError::InvalidChannelId(ch.channel_id.clone(), e.to_string()))?;
    if root_bytes.len() != 32 {
        return Err(StateTreeError::InvalidChannelId(
            ch.channel_id.clone(),
            format!("expected 32-byte root_hash_hex, got {}", root_bytes.len()),
        ));
    }
    let clean_cid = ch
        .channel_id
        .trim()
        .strip_prefix("0x")
        .unwrap_or(ch.channel_id.trim())
        .to_lowercase();
    let cid_bytes = clean_cid.as_bytes();
    let status_byte: u8 = match ch.status {
        ChannelStatus::OPEN => 0,
        ChannelStatus::CLOSED => 1,
        ChannelStatus::REFUNDED => 2,
    };

    let mut buf = Vec::with_capacity(173 + cid_bytes.len());
    buf.extend_from_slice(&(cid_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(cid_bytes);
    buf.extend_from_slice(&sender_h32);
    buf.extend_from_slice(&recipient_h32);
    buf.extend_from_slice(&ch.deposit_pulse.to_be_bytes());
    buf.extend_from_slice(&root_bytes);
    buf.extend_from_slice(&ch.max_steps.to_be_bytes());
    buf.extend_from_slice(&ch.unit_price_pulse.to_be_bytes());
    buf.extend_from_slice(&ch.expires_at.to_be_bytes());
    buf.push(status_byte);
    buf.extend_from_slice(&ch.settled_amount_pulse.to_be_bytes());
    buf.extend_from_slice(&ch.steps_settled.to_be_bytes());
    buf.extend_from_slice(&ch.opened_height.to_be_bytes());
    Ok(buf)
}

pub fn channel_leaf_value(ch: Option<&ChannelState>) -> Result<H256, StateTreeError> {
    match ch {
        None => Ok(H256::zero()),
        Some(c) => {
            let bin = encode_channel_binary(c)?;
            Ok(H256::from(sha3_256_tagged(TAG_CHANNEL_VAL, &bin)))
        }
    }
}

/// Computes the experimental V2 state commitment binding the SMT root together with
/// `total_minted_pulse` and `total_burned_pulse`.
pub fn compute_state_commitment_v2(
    smt_root: &[u8; 32],
    total_minted_pulse: u128,
    total_burned_pulse: u128,
) -> [u8; 32] {
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(smt_root);
    payload.extend_from_slice(&total_minted_pulse.to_be_bytes());
    payload.extend_from_slice(&total_burned_pulse.to_be_bytes());
    sha3_256_tagged(TAG_STATE_COMMITMENT_V2, &payload)
}
