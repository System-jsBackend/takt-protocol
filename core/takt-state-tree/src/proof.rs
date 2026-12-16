use crate::encoding::{
    account_key, account_leaf_value, compute_state_commitment_v2, StateTreeError,
};
use crate::hasher::Sha3_256Hasher;
use serde::{Deserialize, Serialize};
use sparse_merkle_tree::{CompiledMerkleProof, H256};

/// Serializable account membership or non-membership proof for an experimental V2 state root.
///
/// SECURITY NOTICE (Trust Model):
/// A root hash returned alongside a proof by the same RPC/proof server MUST NOT be trusted
/// on its own. Independent clients MUST compare `smt_root_v2` / `state_root_v2` against a
/// trusted block header commitment, light-client state, or multi-node quorum checkpoint before
/// accepting proof verification results.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountProof {
    pub experimental: bool,
    pub address: String,
    pub account_key_hex: String,
    pub exists: bool,
    pub balance_pulse: String,
    pub nonce: u64,
    pub height: u64,
    pub tip_hash: String,
    pub smt_root_v2: String,
    pub state_root_v2: String,
    pub total_minted_pulse: String,
    pub total_burned_pulse: String,
    pub proof_hex: String,
    pub trust_warning: String,
}

/// Verifies an encoded account proof against an independently trusted `smt_root` (`[u8; 32]`).
///
/// Supports both membership (`balance_pulse > 0 || nonce > 0`, `exists == true`) and
/// non-membership (`balance_pulse == 0 && nonce == 0`, `exists == false`) verification.
pub fn verify_account_proof_against_smt_root(
    address: &str,
    balance_pulse: u128,
    nonce: u64,
    expected_exists: Option<bool>,
    proof_bytes: &[u8],
    trusted_smt_root: &[u8; 32],
) -> Result<bool, StateTreeError> {
    let derived_exists = balance_pulse > 0 || nonce > 0;
    if let Some(flag) = expected_exists {
        if flag != derived_exists {
            return Ok(false);
        }
    }

    if proof_bytes.is_empty() {
        return Ok(false);
    }

    let key = account_key(address)?;
    let leaf = account_leaf_value(balance_pulse, nonce);
    let root = H256::from(*trusted_smt_root);
    let compiled = CompiledMerkleProof(proof_bytes.to_vec());

    match compiled.verify::<Sha3_256Hasher>(&root, vec![(key, leaf)]) {
        Ok(valid) => Ok(valid),
        Err(_) => Ok(false),
    }
}

/// Verifies both the SMT membership/non-membership proof against `claimed_smt_root` AND
/// checks that `(claimed_smt_root, total_minted_pulse, total_burned_pulse)` matches the
/// caller's independently trusted `trusted_state_root_v2`.
#[allow(clippy::too_many_arguments)]
pub fn verify_account_proof_against_state_root_v2(
    address: &str,
    balance_pulse: u128,
    nonce: u64,
    expected_exists: Option<bool>,
    proof_bytes: &[u8],
    claimed_smt_root: &[u8; 32],
    total_minted_pulse: u128,
    total_burned_pulse: u128,
    trusted_state_root_v2: &[u8; 32],
) -> Result<bool, StateTreeError> {
    let expected_commit =
        compute_state_commitment_v2(claimed_smt_root, total_minted_pulse, total_burned_pulse);
    if &expected_commit != trusted_state_root_v2 {
        return Ok(false);
    }
    verify_account_proof_against_smt_root(
        address,
        balance_pulse,
        nonce,
        expected_exists,
        proof_bytes,
        claimed_smt_root,
    )
}

pub fn decode_hex_32(raw: &str) -> Result<[u8; 32], StateTreeError> {
    let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let bytes = hex::decode(clean).map_err(|e| StateTreeError::InvalidProof(e.to_string()))?;
    if bytes.len() != 32 {
        return Err(StateTreeError::InvalidProof(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}
