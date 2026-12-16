use crate::error::AssetError;
use crate::types::{ensure_non_mainnet_chain, validate_takt_address, BurnPolicy, MintPolicy};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::constants::{ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use takt_core::core2::AssetId;
use takt_core::crypto::{derive_address_from_pubkey, sign_message, verify_signature, TaktKeypair};

/// Domain tag for canonical TAKT-30 operation signing hashes.
pub const TAG_TAKT30_OP_V1: &[u8] = b"TAKT30_OP_V1:";

/// All 8 TAKT-30 native asset operations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum AssetOp {
    CreateAsset {
        name: String,
        symbol: String,
        decimals: u8,
        initial_supply: u128,
        max_supply: u128,
        metadata_uri: String,
        metadata_hash: [u8; 32],
        creation_height: u64,
        mint_policy: MintPolicy,
        burn_policy: BurnPolicy,
    },
    MintAsset {
        asset_id: AssetId,
        to: String,
        amount: u128,
    },
    TransferAsset {
        asset_id: AssetId,
        to: String,
        amount: u128,
    },
    BurnAsset {
        asset_id: AssetId,
        amount: u128,
    },
    ApproveAllowance {
        asset_id: AssetId,
        spender: String,
        amount: u128,
    },
    TransferFrom {
        asset_id: AssetId,
        owner: String,
        to: String,
        amount: u128,
    },
    RevokeAllowance {
        asset_id: AssetId,
        spender: String,
    },
    RenounceMintAuthority {
        asset_id: AssetId,
    },
}

/// ML-DSA-65 signed envelope for a TAKT-30 operation with `chain_id` and `nonce` replay protection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedAssetOp {
    pub chain_id: u64,
    pub signer: String,
    pub nonce: u64,
    pub op: AssetOp,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

fn update_len_prefixed(h: &mut Sha3_256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn encode_mint_policy(p: MintPolicy) -> u8 {
    match p {
        MintPolicy::FixedSupply => 1,
        MintPolicy::Capped => 2,
        MintPolicy::Unlimited => 3,
    }
}

fn encode_burn_policy(p: BurnPolicy) -> u8 {
    match p {
        BurnPolicy::HolderCanBurn => 1,
        BurnPolicy::IssuerOnly => 2,
        BurnPolicy::NonBurnable => 3,
    }
}

/// Computes the deterministic, domain-separated SHA3-256 signing hash for a TAKT-30 operation.
pub fn compute_asset_op_sighash(chain_id: u64, signer: &str, nonce: u64, op: &AssetOp) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(TAG_TAKT30_OP_V1);
    h.update(chain_id.to_le_bytes());
    update_len_prefixed(&mut h, signer.as_bytes());
    h.update(nonce.to_le_bytes());

    match op {
        AssetOp::CreateAsset {
            name,
            symbol,
            decimals,
            initial_supply,
            max_supply,
            metadata_uri,
            metadata_hash,
            creation_height,
            mint_policy,
            burn_policy,
        } => {
            h.update([1u8]);
            update_len_prefixed(&mut h, name.as_bytes());
            update_len_prefixed(&mut h, symbol.as_bytes());
            h.update([*decimals]);
            h.update(initial_supply.to_le_bytes());
            h.update(max_supply.to_le_bytes());
            update_len_prefixed(&mut h, metadata_uri.as_bytes());
            h.update(metadata_hash);
            h.update(creation_height.to_le_bytes());
            h.update([encode_mint_policy(*mint_policy)]);
            h.update([encode_burn_policy(*burn_policy)]);
        }
        AssetOp::MintAsset {
            asset_id,
            to,
            amount,
        } => {
            h.update([2u8]);
            h.update(asset_id.0);
            update_len_prefixed(&mut h, to.as_bytes());
            h.update(amount.to_le_bytes());
        }
        AssetOp::TransferAsset {
            asset_id,
            to,
            amount,
        } => {
            h.update([3u8]);
            h.update(asset_id.0);
            update_len_prefixed(&mut h, to.as_bytes());
            h.update(amount.to_le_bytes());
        }
        AssetOp::BurnAsset { asset_id, amount } => {
            h.update([4u8]);
            h.update(asset_id.0);
            h.update(amount.to_le_bytes());
        }
        AssetOp::ApproveAllowance {
            asset_id,
            spender,
            amount,
        } => {
            h.update([5u8]);
            h.update(asset_id.0);
            update_len_prefixed(&mut h, spender.as_bytes());
            h.update(amount.to_le_bytes());
        }
        AssetOp::TransferFrom {
            asset_id,
            owner,
            to,
            amount,
        } => {
            h.update([6u8]);
            h.update(asset_id.0);
            update_len_prefixed(&mut h, owner.as_bytes());
            update_len_prefixed(&mut h, to.as_bytes());
            h.update(amount.to_le_bytes());
        }
        AssetOp::RevokeAllowance { asset_id, spender } => {
            h.update([7u8]);
            h.update(asset_id.0);
            update_len_prefixed(&mut h, spender.as_bytes());
        }
        AssetOp::RenounceMintAuthority { asset_id } => {
            h.update([8u8]);
            h.update(asset_id.0);
        }
    }

    h.finalize().into()
}

/// Signs a TAKT-30 operation with an ML-DSA-65 `TaktKeypair`.
pub fn sign_asset_op(
    keypair: &TaktKeypair,
    chain_id: u64,
    nonce: u64,
    op: AssetOp,
) -> Result<SignedAssetOp, AssetError> {
    ensure_non_mainnet_chain(chain_id)?;
    let sighash = compute_asset_op_sighash(chain_id, &keypair.address, nonce, &op);
    let sig =
        sign_message(&sighash, &keypair.secret_key).map_err(|_| AssetError::InvalidSignature)?;
    Ok(SignedAssetOp {
        chain_id,
        signer: keypair.address.clone(),
        nonce,
        op,
        signer_pubkey_hex: hex::encode(keypair.public_key),
        signature_hex: hex::encode(sig),
    })
}

/// Verifies chain_id, signer address, pubkey-to-address binding, and ML-DSA-65 signature.
pub fn verify_signed_asset_op_auth(signed: &SignedAssetOp) -> Result<(), AssetError> {
    ensure_non_mainnet_chain(signed.chain_id)?;
    validate_takt_address(&signed.signer)?;

    let pk_bytes =
        hex::decode(&signed.signer_pubkey_hex).map_err(|_| AssetError::InvalidSignature)?;
    if pk_bytes.len() != ML_DSA_65_PK_LEN {
        return Err(AssetError::InvalidSignature);
    }

    let derived_addr =
        derive_address_from_pubkey(&pk_bytes).map_err(|_| AssetError::InvalidSignature)?;
    if derived_addr != signed.signer {
        return Err(AssetError::SignerPubkeyMismatch(signed.signer.clone()));
    }

    let sig_bytes = hex::decode(&signed.signature_hex).map_err(|_| AssetError::InvalidSignature)?;
    if sig_bytes.len() != ML_DSA_65_SIG_LEN {
        return Err(AssetError::InvalidSignature);
    }

    let sighash =
        compute_asset_op_sighash(signed.chain_id, &signed.signer, signed.nonce, &signed.op);
    if !verify_signature(&sighash, &sig_bytes, &pk_bytes) {
        return Err(AssetError::InvalidSignature);
    }

    Ok(())
}
