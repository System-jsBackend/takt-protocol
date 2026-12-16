use crate::error::AssetError;
use crate::ops::{verify_signed_asset_op_auth, AssetOp, SignedAssetOp};
use crate::smt::{AssetBalanceProof, AssetSmtTree};
use crate::types::{
    asset_id_to_hex, derive_asset_id, ensure_non_mainnet_chain, validate_asset_metadata_inputs,
    validate_takt_address, AssetMetadata, AssetRegistryConfig, AuthorityStatus, BurnPolicy,
    MintPolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use takt_core::core2::{AssetId, AssetStandardVersion};

/// Receipt returned after successfully applying a signed TAKT-30 operation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssetOpReceipt {
    pub asset_id: AssetId,
    pub signer: String,
    pub nonce: u64,
    pub new_smt_root: [u8; 32],
    pub native_takt_minted: u128,
}

/// Experimental, non-consensus TAKT-30 native asset state machine.
///
/// Strictly separated from native TAKT L1 balances (`native_takt_minted` is always `0`).
/// Rejects `MAINNET_CHAIN_ID` (71400).
pub struct AssetRegistry {
    chain_id: u64,
    config: AssetRegistryConfig,
    assets: BTreeMap<AssetId, AssetMetadata>,
    balances: BTreeMap<(AssetId, String), u128>,
    allowances: BTreeMap<(AssetId, String, String), u128>,
    nonces: BTreeMap<String, u64>,
    smt: AssetSmtTree,
}

impl AssetRegistry {
    /// Creates a new `AssetRegistry` for `chain_id`. Rejects `MAINNET_CHAIN_ID`.
    pub fn new(chain_id: u64, config: AssetRegistryConfig) -> Result<Self, AssetError> {
        ensure_non_mainnet_chain(chain_id)?;
        Ok(Self {
            chain_id,
            config,
            assets: BTreeMap::new(),
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            nonces: BTreeMap::new(),
            smt: AssetSmtTree::new(),
        })
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn config(&self) -> AssetRegistryConfig {
        self.config
    }

    pub fn get_asset(&self, asset_id: &AssetId) -> Option<&AssetMetadata> {
        self.assets.get(asset_id)
    }

    pub fn list_assets(&self) -> Vec<&AssetMetadata> {
        self.assets.values().collect()
    }

    pub fn balance_of(&self, asset_id: &AssetId, address: &str) -> u128 {
        self.balances
            .get(&(*asset_id, address.to_string()))
            .copied()
            .unwrap_or(0)
    }

    pub fn total_supply(&self, asset_id: &AssetId) -> Option<u128> {
        self.assets.get(asset_id).map(|m| m.circulating_supply)
    }

    pub fn allowance(&self, asset_id: &AssetId, owner: &str, spender: &str) -> u128 {
        self.allowances
            .get(&(*asset_id, owner.to_string(), spender.to_string()))
            .copied()
            .unwrap_or(0)
    }

    pub fn nonce_of(&self, address: &str) -> u64 {
        self.nonces.get(address).copied().unwrap_or(0)
    }

    pub fn smt_root(&self) -> [u8; 32] {
        self.smt.root()
    }

    pub fn get_asset_proof(
        &self,
        asset_id: &AssetId,
        address: &str,
    ) -> Result<AssetBalanceProof, AssetError> {
        if !self.assets.contains_key(asset_id) {
            return Err(AssetError::AssetNotFound(asset_id_to_hex(asset_id)));
        }
        validate_takt_address(address)?;
        let bal = self.balance_of(asset_id, address);
        self.smt.prove_balance(asset_id, address, bal)
    }

    fn set_balance(
        &mut self,
        asset_id: &AssetId,
        address: &str,
        new_balance: u128,
    ) -> Result<(), AssetError> {
        let key = (*asset_id, address.to_string());
        if new_balance == 0 {
            self.balances.remove(&key);
        } else {
            self.balances.insert(key, new_balance);
        }
        self.smt.update_balance(asset_id, address, new_balance)?;
        Ok(())
    }

    fn require_asset(&self, asset_id: &AssetId) -> Result<&AssetMetadata, AssetError> {
        self.assets
            .get(asset_id)
            .ok_or_else(|| AssetError::AssetNotFound(asset_id_to_hex(asset_id)))
    }

    /// Verifies ML-DSA-65 signature, chain_id, nonce, and applies the TAKT-30 operation atomically.
    pub fn apply_signed_op(
        &mut self,
        signed: &SignedAssetOp,
    ) -> Result<AssetOpReceipt, AssetError> {
        ensure_non_mainnet_chain(signed.chain_id)?;
        if signed.chain_id != self.chain_id {
            return Err(AssetError::ChainIdMismatch {
                expected: self.chain_id,
                got: signed.chain_id,
            });
        }

        verify_signed_asset_op_auth(signed)?;

        let expected_nonce = self.nonce_of(&signed.signer);
        if signed.nonce != expected_nonce {
            return Err(AssetError::InvalidNonce {
                address: signed.signer.clone(),
                expected: expected_nonce,
                got: signed.nonce,
            });
        }

        let asset_id = match &signed.op {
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
            } => self.exec_create_asset(
                &signed.signer,
                signed.nonce,
                name,
                symbol,
                *decimals,
                *initial_supply,
                *max_supply,
                metadata_uri,
                *metadata_hash,
                *creation_height,
                *mint_policy,
                *burn_policy,
            )?,
            AssetOp::MintAsset {
                asset_id,
                to,
                amount,
            } => {
                self.exec_mint_asset(&signed.signer, asset_id, to, *amount)?;
                *asset_id
            }
            AssetOp::TransferAsset {
                asset_id,
                to,
                amount,
            } => {
                self.exec_transfer_asset(&signed.signer, asset_id, to, *amount)?;
                *asset_id
            }
            AssetOp::BurnAsset { asset_id, amount } => {
                self.exec_burn_asset(&signed.signer, asset_id, *amount)?;
                *asset_id
            }
            AssetOp::ApproveAllowance {
                asset_id,
                spender,
                amount,
            } => {
                self.exec_approve_allowance(&signed.signer, asset_id, spender, *amount)?;
                *asset_id
            }
            AssetOp::TransferFrom {
                asset_id,
                owner,
                to,
                amount,
            } => {
                self.exec_transfer_from(&signed.signer, asset_id, owner, to, *amount)?;
                *asset_id
            }
            AssetOp::RevokeAllowance { asset_id, spender } => {
                self.exec_revoke_allowance(&signed.signer, asset_id, spender)?;
                *asset_id
            }
            AssetOp::RenounceMintAuthority { asset_id } => {
                self.exec_renounce_mint_authority(&signed.signer, asset_id)?;
                *asset_id
            }
        };

        let next_nonce = expected_nonce
            .checked_add(1)
            .ok_or(AssetError::ArithmeticOverflow)?;
        self.nonces.insert(signed.signer.clone(), next_nonce);

        Ok(AssetOpReceipt {
            asset_id,
            signer: signed.signer.clone(),
            nonce: signed.nonce,
            new_smt_root: self.smt.root(),
            native_takt_minted: 0,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_create_asset(
        &mut self,
        issuer: &str,
        creator_nonce: u64,
        name: &str,
        symbol: &str,
        decimals: u8,
        initial_supply: u128,
        max_supply: u128,
        metadata_uri: &str,
        metadata_hash: [u8; 32],
        creation_height: u64,
        mint_policy: MintPolicy,
        burn_policy: BurnPolicy,
    ) -> Result<AssetId, AssetError> {
        validate_asset_metadata_inputs(name, symbol, decimals, metadata_uri)?;

        match mint_policy {
            MintPolicy::Unlimited => {
                if !self.config.allow_unlimited_mint {
                    return Err(AssetError::UnlimitedMintDisabled);
                }
            }
            MintPolicy::FixedSupply => {
                if max_supply == 0 || initial_supply != max_supply {
                    return Err(AssetError::InvalidMetadata(
                        "FixedSupply requires max_supply > 0 and initial_supply == max_supply"
                            .to_string(),
                    ));
                }
            }
            MintPolicy::Capped => {
                if max_supply == 0 || initial_supply > max_supply {
                    return Err(AssetError::InvalidMetadata(
                        "Capped requires max_supply > 0 and initial_supply <= max_supply"
                            .to_string(),
                    ));
                }
            }
        }

        let name_trimmed = name.trim().to_string();
        let symbol_trimmed = symbol.trim().to_string();
        let asset_id = derive_asset_id(
            self.chain_id,
            issuer,
            creator_nonce,
            &name_trimmed,
            &symbol_trimmed,
            decimals,
            &metadata_hash,
        );

        if self.assets.contains_key(&asset_id) {
            return Err(AssetError::AssetAlreadyExists(asset_id_to_hex(&asset_id)));
        }

        let metadata = AssetMetadata {
            asset_id,
            name: name_trimmed,
            symbol: symbol_trimmed,
            decimals,
            max_supply,
            circulating_supply: initial_supply,
            issuer: issuer.to_string(),
            metadata_uri: metadata_uri.to_string(),
            metadata_hash,
            creation_height,
            mint_policy,
            burn_policy,
            authority_status: AuthorityStatus::Active,
            standard_version: AssetStandardVersion::Takt30V1,
        };

        self.assets.insert(asset_id, metadata);
        if initial_supply > 0 {
            self.set_balance(&asset_id, issuer, initial_supply)?;
        }

        Ok(asset_id)
    }

    fn exec_mint_asset(
        &mut self,
        signer: &str,
        asset_id: &AssetId,
        to: &str,
        amount: u128,
    ) -> Result<(), AssetError> {
        if amount == 0 {
            return Err(AssetError::InvalidAmount(
                "mint amount must be > 0".to_string(),
            ));
        }
        validate_takt_address(to)?;

        let meta = self.require_asset(asset_id)?.clone();
        if meta.issuer != signer {
            return Err(AssetError::Unauthorized(
                "only asset issuer can mint".to_string(),
            ));
        }
        if meta.authority_status == AuthorityStatus::Renounced {
            return Err(AssetError::MintAuthorityRenounced);
        }
        match meta.mint_policy {
            MintPolicy::FixedSupply => return Err(AssetError::MintingDisabledByPolicy),
            MintPolicy::Unlimited if !self.config.allow_unlimited_mint => {
                return Err(AssetError::UnlimitedMintDisabled)
            }
            MintPolicy::Capped | MintPolicy::Unlimited => {}
        }

        let new_supply = meta
            .circulating_supply
            .checked_add(amount)
            .ok_or(AssetError::ArithmeticOverflow)?;
        if meta.mint_policy == MintPolicy::Capped && new_supply > meta.max_supply {
            return Err(AssetError::MaxSupplyExceeded {
                circulating: meta.circulating_supply,
                amount,
                max_supply: meta.max_supply,
            });
        }

        let to_bal = self.balance_of(asset_id, to);
        let new_to_bal = to_bal
            .checked_add(amount)
            .ok_or(AssetError::ArithmeticOverflow)?;

        self.set_balance(asset_id, to, new_to_bal)?;
        if let Some(m) = self.assets.get_mut(asset_id) {
            m.circulating_supply = new_supply;
        }
        Ok(())
    }

    fn exec_transfer_asset(
        &mut self,
        signer: &str,
        asset_id: &AssetId,
        to: &str,
        amount: u128,
    ) -> Result<(), AssetError> {
        if amount == 0 {
            return Err(AssetError::InvalidAmount(
                "transfer amount must be > 0".to_string(),
            ));
        }
        validate_takt_address(to)?;
        self.require_asset(asset_id)?;

        let from_bal = self.balance_of(asset_id, signer);
        let new_from_bal = from_bal
            .checked_sub(amount)
            .ok_or(AssetError::InsufficientBalance {
                available: from_bal,
                required: amount,
            })?;

        if signer == to {
            return Ok(());
        }

        let to_bal = self.balance_of(asset_id, to);
        let new_to_bal = to_bal
            .checked_add(amount)
            .ok_or(AssetError::ArithmeticOverflow)?;

        self.set_balance(asset_id, signer, new_from_bal)?;
        self.set_balance(asset_id, to, new_to_bal)?;
        Ok(())
    }

    fn exec_burn_asset(
        &mut self,
        signer: &str,
        asset_id: &AssetId,
        amount: u128,
    ) -> Result<(), AssetError> {
        if amount == 0 {
            return Err(AssetError::InvalidAmount(
                "burn amount must be > 0".to_string(),
            ));
        }
        let meta = self.require_asset(asset_id)?.clone();
        match meta.burn_policy {
            BurnPolicy::NonBurnable => return Err(AssetError::BurningDisabledByPolicy),
            BurnPolicy::IssuerOnly if meta.issuer != signer => {
                return Err(AssetError::Unauthorized(
                    "only issuer can burn under IssuerOnly policy".to_string(),
                ))
            }
            BurnPolicy::HolderCanBurn | BurnPolicy::IssuerOnly => {}
        }

        let bal = self.balance_of(asset_id, signer);
        let new_bal = bal
            .checked_sub(amount)
            .ok_or(AssetError::InsufficientBalance {
                available: bal,
                required: amount,
            })?;
        let new_supply = meta
            .circulating_supply
            .checked_sub(amount)
            .ok_or(AssetError::ArithmeticOverflow)?;

        self.set_balance(asset_id, signer, new_bal)?;
        if let Some(m) = self.assets.get_mut(asset_id) {
            m.circulating_supply = new_supply;
        }
        Ok(())
    }

    fn exec_approve_allowance(
        &mut self,
        signer: &str,
        asset_id: &AssetId,
        spender: &str,
        amount: u128,
    ) -> Result<(), AssetError> {
        validate_takt_address(spender)?;
        self.require_asset(asset_id)?;

        let key = (*asset_id, signer.to_string(), spender.to_string());
        if amount == 0 {
            self.allowances.remove(&key);
        } else {
            self.allowances.insert(key, amount);
        }
        Ok(())
    }

    fn exec_transfer_from(
        &mut self,
        spender: &str,
        asset_id: &AssetId,
        owner: &str,
        to: &str,
        amount: u128,
    ) -> Result<(), AssetError> {
        if amount == 0 {
            return Err(AssetError::InvalidAmount(
                "transfer_from amount must be > 0".to_string(),
            ));
        }
        validate_takt_address(owner)?;
        validate_takt_address(to)?;
        self.require_asset(asset_id)?;

        let allowed = self.allowance(asset_id, owner, spender);
        let new_allowed = allowed
            .checked_sub(amount)
            .ok_or(AssetError::InsufficientAllowance {
                available: allowed,
                required: amount,
            })?;

        let owner_bal = self.balance_of(asset_id, owner);
        let new_owner_bal =
            owner_bal
                .checked_sub(amount)
                .ok_or(AssetError::InsufficientBalance {
                    available: owner_bal,
                    required: amount,
                })?;

        if owner != to {
            let to_bal = self.balance_of(asset_id, to);
            let new_to_bal = to_bal
                .checked_add(amount)
                .ok_or(AssetError::ArithmeticOverflow)?;
            self.set_balance(asset_id, owner, new_owner_bal)?;
            self.set_balance(asset_id, to, new_to_bal)?;
        }

        let key = (*asset_id, owner.to_string(), spender.to_string());
        if new_allowed == 0 {
            self.allowances.remove(&key);
        } else {
            self.allowances.insert(key, new_allowed);
        }
        Ok(())
    }

    fn exec_revoke_allowance(
        &mut self,
        signer: &str,
        asset_id: &AssetId,
        spender: &str,
    ) -> Result<(), AssetError> {
        validate_takt_address(spender)?;
        self.require_asset(asset_id)?;
        self.allowances
            .remove(&(*asset_id, signer.to_string(), spender.to_string()));
        Ok(())
    }

    fn exec_renounce_mint_authority(
        &mut self,
        signer: &str,
        asset_id: &AssetId,
    ) -> Result<(), AssetError> {
        let meta = self.require_asset(asset_id)?;
        if meta.issuer != signer {
            return Err(AssetError::Unauthorized(
                "only asset issuer can renounce mint authority".to_string(),
            ));
        }
        if meta.authority_status == AuthorityStatus::Renounced {
            return Err(AssetError::MintAuthorityAlreadyRenounced);
        }
        if let Some(m) = self.assets.get_mut(asset_id) {
            m.authority_status = AuthorityStatus::Renounced;
        }
        Ok(())
    }
}
