use crate::error::AssetError;
use crate::types::{asset_id_to_hex, validate_takt_address};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use sparse_merkle_tree::{
    default_store::DefaultStore, CompiledMerkleProof, SparseMerkleTree, H256,
};
use takt_core::core2::AssetId;
use takt_state_tree::{Sha3_256Hasher, UNTRUSTED_PROOF_SERVER_WARNING};

/// Experimental SMT namespace prefix for TAKT-30 asset balance leaves.
pub const TAG_TAKT30_SMT_BAL: &[u8] = b"TAKT30_SMT_V1:BAL:";

/// Domain tag for TAKT-30 asset balance leaf values.
pub const TAG_TAKT30_SMT_VAL: &[u8] = b"TAKT30_SMT_V1:VAL:";

/// Derives the domain-separated 32-byte SMT key for `(asset_id, address)` under `TAKT30_SMT_V1:BAL:`.
pub fn asset_balance_smt_key(asset_id: &AssetId, address: &str) -> Result<H256, AssetError> {
    let addr_hash = validate_takt_address(address)?;
    let mut h = Sha3_256::new();
    h.update(TAG_TAKT30_SMT_BAL);
    h.update(asset_id.0);
    h.update(addr_hash);
    let digest: [u8; 32] = h.finalize().into();
    Ok(H256::from(digest))
}

/// Encodes an asset balance into an SMT leaf value (`H256::zero()` for zero balance / non-membership).
pub fn asset_balance_leaf_value(balance: u128) -> H256 {
    if balance == 0 {
        return H256::zero();
    }
    let mut h = Sha3_256::new();
    h.update(TAG_TAKT30_SMT_VAL);
    h.update(balance.to_le_bytes());
    let digest: [u8; 32] = h.finalize().into();
    H256::from(digest)
}

/// Serializable membership or non-membership proof for an experimental TAKT-30 asset balance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetBalanceProof {
    pub experimental: bool,
    pub namespace: String,
    pub asset_id_hex: String,
    pub address: String,
    pub balance: String,
    pub exists: bool,
    pub smt_key_hex: String,
    pub smt_root_hex: String,
    pub proof_hex: String,
    pub trust_warning: String,
}

/// Experimental Sparse Merkle Tree storing TAKT-30 asset balances under `TAKT30_SMT_V1:BAL:`.
pub struct AssetSmtTree {
    smt: SparseMerkleTree<Sha3_256Hasher, H256, DefaultStore<H256>>,
}

impl Default for AssetSmtTree {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetSmtTree {
    pub fn new() -> Self {
        Self {
            smt: SparseMerkleTree::default(),
        }
    }

    /// Returns the current 32-byte SMT root.
    pub fn root(&self) -> [u8; 32] {
        (*self.smt.root()).into()
    }

    /// Updates `(asset_id, address)` balance in the SMT and returns the new 32-byte root.
    pub fn update_balance(
        &mut self,
        asset_id: &AssetId,
        address: &str,
        balance: u128,
    ) -> Result<[u8; 32], AssetError> {
        let key = asset_balance_smt_key(asset_id, address)?;
        let leaf = asset_balance_leaf_value(balance);
        self.smt
            .update(key, leaf)
            .map_err(|e| AssetError::SmtError(e.to_string()))?;
        Ok(self.root())
    }

    /// Generates an SMT membership or non-membership proof for `(asset_id, address)` with `balance`.
    pub fn prove_balance(
        &self,
        asset_id: &AssetId,
        address: &str,
        balance: u128,
    ) -> Result<AssetBalanceProof, AssetError> {
        let key = asset_balance_smt_key(asset_id, address)?;
        let merkle_proof = self
            .smt
            .merkle_proof(vec![key])
            .map_err(|e| AssetError::SmtError(e.to_string()))?;
        let compiled = merkle_proof
            .compile(vec![key])
            .map_err(|e| AssetError::SmtError(e.to_string()))?;

        let key_bytes: [u8; 32] = key.into();
        Ok(AssetBalanceProof {
            experimental: true,
            namespace: "TAKT30_SMT_V1:BAL:".to_string(),
            asset_id_hex: asset_id_to_hex(asset_id),
            address: address.to_string(),
            balance: balance.to_string(),
            exists: balance > 0,
            smt_key_hex: hex::encode(key_bytes),
            smt_root_hex: hex::encode(self.root()),
            proof_hex: hex::encode(compiled.0),
            trust_warning: UNTRUSTED_PROOF_SERVER_WARNING.to_string(),
        })
    }
}

/// Verifies an `AssetBalanceProof` against an independently trusted 32-byte `trusted_smt_root`.
pub fn verify_asset_balance_proof(
    asset_id: &AssetId,
    address: &str,
    balance: u128,
    proof_bytes: &[u8],
    trusted_smt_root: &[u8; 32],
) -> Result<bool, AssetError> {
    if proof_bytes.is_empty() {
        return Ok(false);
    }
    let key = asset_balance_smt_key(asset_id, address)?;
    let leaf = asset_balance_leaf_value(balance);
    let root = H256::from(*trusted_smt_root);
    let compiled = CompiledMerkleProof(proof_bytes.to_vec());
    match compiled.verify::<Sha3_256Hasher>(&root, vec![(key, leaf)]) {
        Ok(valid) => Ok(valid),
        Err(_) => Ok(false),
    }
}
