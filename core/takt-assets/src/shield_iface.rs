use crate::error::AssetError;
use crate::types::AssetMetadata;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use takt_core::core2::AssetId;

/// Domain tag for multi-asset shielded note commitments.
pub const TAG_TAKT30_SHIELD_NOTE_V1: &[u8] = b"TAKT30_SHIELD_NOTE_V1:";

/// Future integration interface for `takt-shield` multi-asset privacy.
///
/// Implementations must preserve strict asset isolation (no cross-asset conversion)
/// and exact per-asset supply conservation (`transparent + shielded + burned == minted`).
pub trait MultiAssetShieldInterface {
    /// Computes a domain-separated commitment for `(asset_id, amount, blinding)`.
    fn asset_commitment_tag(
        &self,
        asset_id: &AssetId,
        amount: u128,
        blinding: &[u8; 32],
    ) -> [u8; 32];

    /// Returns `true` if `metadata` is eligible for shielded pool wrapping.
    fn can_shield_asset(&self, metadata: &AssetMetadata) -> bool;

    /// Records a shield deposit into the multi-asset shielded pool.
    fn shield_asset_note(
        &mut self,
        asset_id: &AssetId,
        owner: &str,
        amount: u128,
        commitment: [u8; 32],
    ) -> Result<(), AssetError>;

    /// Records an unshield withdrawal from the multi-asset shielded pool.
    fn unshield_asset_note(
        &mut self,
        asset_id: &AssetId,
        recipient: &str,
        amount: u128,
        nullifier: [u8; 32],
    ) -> Result<(), AssetError>;

    /// Returns the total shielded balance held for `asset_id`.
    fn shielded_pool_balance(&self, asset_id: &AssetId) -> u128;
}

/// Reference in-memory sandbox implementation of `MultiAssetShieldInterface` for testing.
#[derive(Debug, Default)]
pub struct SandboxMultiAssetShield {
    pool_balances: BTreeMap<AssetId, u128>,
    commitments: BTreeSet<[u8; 32]>,
    nullifiers: BTreeSet<[u8; 32]>,
}

impl MultiAssetShieldInterface for SandboxMultiAssetShield {
    fn asset_commitment_tag(
        &self,
        asset_id: &AssetId,
        amount: u128,
        blinding: &[u8; 32],
    ) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(TAG_TAKT30_SHIELD_NOTE_V1);
        h.update(asset_id.0);
        h.update(amount.to_le_bytes());
        h.update(blinding);
        h.finalize().into()
    }

    fn can_shield_asset(&self, _metadata: &AssetMetadata) -> bool {
        true
    }

    fn shield_asset_note(
        &mut self,
        asset_id: &AssetId,
        _owner: &str,
        amount: u128,
        commitment: [u8; 32],
    ) -> Result<(), AssetError> {
        if amount == 0 {
            return Err(AssetError::InvalidAmount(
                "shield amount must be > 0".to_string(),
            ));
        }
        if !self.commitments.insert(commitment) {
            return Err(AssetError::InvalidMetadata(
                "duplicate shield note commitment".to_string(),
            ));
        }
        let cur = self.pool_balances.get(asset_id).copied().unwrap_or(0);
        let next = cur
            .checked_add(amount)
            .ok_or(AssetError::ArithmeticOverflow)?;
        self.pool_balances.insert(*asset_id, next);
        Ok(())
    }

    fn unshield_asset_note(
        &mut self,
        asset_id: &AssetId,
        _recipient: &str,
        amount: u128,
        nullifier: [u8; 32],
    ) -> Result<(), AssetError> {
        if amount == 0 {
            return Err(AssetError::InvalidAmount(
                "unshield amount must be > 0".to_string(),
            ));
        }
        if self.nullifiers.contains(&nullifier) {
            return Err(AssetError::InvalidMetadata(
                "nullifier already spent".to_string(),
            ));
        }
        let cur = self.pool_balances.get(asset_id).copied().unwrap_or(0);
        let next = cur
            .checked_sub(amount)
            .ok_or(AssetError::InsufficientBalance {
                available: cur,
                required: amount,
            })?;
        self.nullifiers.insert(nullifier);
        self.pool_balances.insert(*asset_id, next);
        Ok(())
    }

    fn shielded_pool_balance(&self, asset_id: &AssetId) -> u128 {
        self.pool_balances.get(asset_id).copied().unwrap_or(0)
    }
}
