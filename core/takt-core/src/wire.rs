use crate::constants::{CHANNEL_ID_DOMAIN, PROTOCOL_MAGIC};
use crate::crypto::{address_to_hash32, sha3_256, CryptoError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const TX_TYPE_TRANSFER: u8 = 0x01;
pub const TX_TYPE_OPEN_CHANNEL: u8 = 0x02;
pub const TX_TYPE_CLOSE_CHANNEL: u8 = 0x03;
pub const TX_TYPE_REFUND_CHANNEL: u8 = 0x04;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid hex field: {0}")]
    Hex(String),
    #[error("invalid decimal u128 field: {0}")]
    Amount(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TxPayload {
    Transfer {
        sender: String,
        recipient: String,
        amount_pulse: String,
        fee_pulse: String,
    },
    OpenChannel {
        sender: String,
        recipient: String,
        deposit_pulse: String,
        root_hash_hex: String,
        max_steps: u32,
        unit_price_pulse: String,
        expires_at: u64,
        fee_pulse: String,
    },
    CloseChannel {
        channel_id_hex: String,
        final_preimage_hex: String,
        steps: u32,
        fee_pulse: String,
    },
    RefundChannel {
        channel_id_hex: String,
        fee_pulse: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTransaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub payload: TxPayload,
    pub public_key_hex: String,
    pub signature_hex: String,
}

fn push_header(buf: &mut Vec<u8>, chain_id: u64, tx_type: u8, nonce: u64) {
    buf.extend_from_slice(PROTOCOL_MAGIC);
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.push(tx_type);
    buf.extend_from_slice(&nonce.to_be_bytes());
}

pub fn decode_hex32(s: &str) -> Result<[u8; 32], WireError> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    let b = hex::decode(clean).map_err(|e| WireError::Hex(e.to_string()))?;
    if b.len() != 32 {
        return Err(WireError::Hex(format!(
            "expected 32 bytes, got {}",
            b.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

pub fn encode_transfer_binary(
    chain_id: u64,
    nonce: u64,
    sender: &str,
    recipient: &str,
    amount_pulse: u128,
    fee_pulse: u128,
) -> Result<Vec<u8>, WireError> {
    let s32 = address_to_hash32(sender)?;
    let r32 = address_to_hash32(recipient)?;
    let mut buf = Vec::with_capacity(5 + 8 + 1 + 8 + 32 + 32 + 16 + 16);
    push_header(&mut buf, chain_id, TX_TYPE_TRANSFER, nonce);
    buf.extend_from_slice(&s32);
    buf.extend_from_slice(&r32);
    buf.extend_from_slice(&amount_pulse.to_be_bytes());
    buf.extend_from_slice(&fee_pulse.to_be_bytes());
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
pub fn encode_open_channel_binary(
    chain_id: u64,
    nonce: u64,
    sender: &str,
    recipient: &str,
    deposit_pulse: u128,
    root_hash: &[u8; 32],
    max_steps: u32,
    unit_price_pulse: u128,
    expires_at: u64,
    fee_pulse: u128,
) -> Result<Vec<u8>, WireError> {
    let s32 = address_to_hash32(sender)?;
    let r32 = address_to_hash32(recipient)?;
    let mut buf = Vec::with_capacity(5 + 8 + 1 + 8 + 32 + 32 + 16 + 32 + 4 + 16 + 8 + 16);
    push_header(&mut buf, chain_id, TX_TYPE_OPEN_CHANNEL, nonce);
    buf.extend_from_slice(&s32);
    buf.extend_from_slice(&r32);
    buf.extend_from_slice(&deposit_pulse.to_be_bytes());
    buf.extend_from_slice(root_hash);
    buf.extend_from_slice(&max_steps.to_be_bytes());
    buf.extend_from_slice(&unit_price_pulse.to_be_bytes());
    buf.extend_from_slice(&expires_at.to_be_bytes());
    buf.extend_from_slice(&fee_pulse.to_be_bytes());
    Ok(buf)
}

pub fn encode_close_channel_binary(
    chain_id: u64,
    nonce: u64,
    channel_id: &[u8; 32],
    final_preimage: &[u8; 32],
    steps: u32,
    fee_pulse: u128,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + 8 + 1 + 8 + 32 + 32 + 4 + 16);
    push_header(&mut buf, chain_id, TX_TYPE_CLOSE_CHANNEL, nonce);
    buf.extend_from_slice(channel_id);
    buf.extend_from_slice(final_preimage);
    buf.extend_from_slice(&steps.to_be_bytes());
    buf.extend_from_slice(&fee_pulse.to_be_bytes());
    buf
}

pub fn encode_refund_channel_binary(
    chain_id: u64,
    nonce: u64,
    channel_id: &[u8; 32],
    fee_pulse: u128,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + 8 + 1 + 8 + 32 + 16);
    push_header(&mut buf, chain_id, TX_TYPE_REFUND_CHANNEL, nonce);
    buf.extend_from_slice(channel_id);
    buf.extend_from_slice(&fee_pulse.to_be_bytes());
    buf
}

pub fn derive_channel_id(
    chain_id: u64,
    sender: &str,
    recipient: &str,
    nonce: u64,
    root_hash: &[u8; 32],
) -> Result<[u8; 32], WireError> {
    let s32 = address_to_hash32(sender)?;
    let r32 = address_to_hash32(recipient)?;
    let mut buf = Vec::with_capacity(7 + 8 + 32 + 32 + 8 + 32);
    buf.extend_from_slice(CHANNEL_ID_DOMAIN);
    buf.extend_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&s32);
    buf.extend_from_slice(&r32);
    buf.extend_from_slice(&nonce.to_be_bytes());
    buf.extend_from_slice(root_hash);
    Ok(sha3_256(&buf))
}

impl SignedTransaction {
    pub fn signing_preimage(&self) -> Result<Vec<u8>, WireError> {
        match &self.payload {
            TxPayload::Transfer {
                sender,
                recipient,
                amount_pulse,
                fee_pulse,
            } => {
                let amount = amount_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                let fee = fee_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                encode_transfer_binary(self.chain_id, self.nonce, sender, recipient, amount, fee)
            }
            TxPayload::OpenChannel {
                sender,
                recipient,
                deposit_pulse,
                root_hash_hex,
                max_steps,
                unit_price_pulse,
                expires_at,
                fee_pulse,
            } => {
                let deposit = deposit_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                let unit_price = unit_price_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                let fee = fee_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                let root_hash = decode_hex32(root_hash_hex)?;
                encode_open_channel_binary(
                    self.chain_id,
                    self.nonce,
                    sender,
                    recipient,
                    deposit,
                    &root_hash,
                    *max_steps,
                    unit_price,
                    *expires_at,
                    fee,
                )
            }
            TxPayload::CloseChannel {
                channel_id_hex,
                final_preimage_hex,
                steps,
                fee_pulse,
            } => {
                let channel_id = decode_hex32(channel_id_hex)?;
                let final_preimage = decode_hex32(final_preimage_hex)?;
                let fee = fee_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                Ok(encode_close_channel_binary(
                    self.chain_id,
                    self.nonce,
                    &channel_id,
                    &final_preimage,
                    *steps,
                    fee,
                ))
            }
            TxPayload::RefundChannel {
                channel_id_hex,
                fee_pulse,
            } => {
                let channel_id = decode_hex32(channel_id_hex)?;
                let fee = fee_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                Ok(encode_refund_channel_binary(
                    self.chain_id,
                    self.nonce,
                    &channel_id,
                    fee,
                ))
            }
        }
    }

    pub fn tx_hash(&self) -> Result<[u8; 32], WireError> {
        Ok(sha3_256(&self.signing_preimage()?))
    }

    pub fn fee_pulse(&self) -> Result<u128, WireError> {
        let s = match &self.payload {
            TxPayload::Transfer { fee_pulse, .. }
            | TxPayload::OpenChannel { fee_pulse, .. }
            | TxPayload::CloseChannel { fee_pulse, .. }
            | TxPayload::RefundChannel { fee_pulse, .. } => fee_pulse,
        };
        s.parse::<u128>()
            .map_err(|e| WireError::Amount(e.to_string()))
    }
}
