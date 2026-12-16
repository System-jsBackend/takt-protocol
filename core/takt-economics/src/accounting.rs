//! Strict cross-chain supply & address-role accounting.
//!
//! Enforces two non-negotiable economic accounting invariants:
//! 1. **No wTAKT double-counting**: L1 TAKT locked in `BridgeVault` backs Base `wTAKT`
//!    1:1 (`WrappedTakt.sol`). Economic circulating supply = `l1_unlocked_circulating + w_takt_base_supply`,
//!    NEVER `l1_total + w_takt_base_supply`.
//! 2. **Strict address role separation**: `Pool`, `TreasuryVault`, `Exchange`, `BridgeVault`,
//!    and `Miner` addresses are tracked separately, and wallet addresses are NEVER equated
//!    to unique human identities (Sybil / pool / multi-wallet caveat).

use crate::error::{EconomicsError, Result};
use serde::{Deserialize, Serialize};

/// Role classification for an on-chain address in the economic ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressRole {
    /// Block-producing miner payout address (Note: multiple addresses may belong to one entity).
    Miner,
    /// AMM / DEX liquidity pool contract or custody address.
    Pool,
    /// Protocol treasury, timelock, or miner vesting escrow vault.
    TreasuryVault,
    /// Centralized exchange hot/cold custody wallet.
    Exchange,
    /// L1 lockbox holding TAKT backing 1:1 Base `wTAKT`.
    BridgeVault,
}

impl AddressRole {
    pub fn is_miner(self) -> bool {
        matches!(self, Self::Miner)
    }

    pub fn counts_toward_miner_decentralization(self) -> bool {
        // Only Miner addresses count toward PoW hash/reward concentration.
        // Pool/TreasuryVault/Exchange/BridgeVault balances must NEVER distort miner Gini/HHI.
        matches!(self, Self::Miner)
    }
}

/// Pseudonymous ledger address entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedAddress {
    pub label: String,
    pub role: AddressRole,
    pub liquid_balance_pulse: u128,
    pub vesting_locked_pulse: u128,
    /// Explicit accounting guard: a single human/entity can control N addresses.
    pub represents_unique_human_identity: bool,
}

impl TrackedAddress {
    pub fn new(label: impl Into<String>, role: AddressRole, liquid_balance_pulse: u128) -> Self {
        Self {
            label: label.into(),
            role,
            liquid_balance_pulse,
            vesting_locked_pulse: 0,
            represents_unique_human_identity: false,
        }
    }
}

/// Cross-chain economic supply ledger separating L1 liquid, L1 vesting escrow,
/// L1 bridge reserve, Base `wTAKT`, and burned supply.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EconomicSupplyLedger {
    pub gross_minted_pulse: u128,
    pub total_fee_burned_pulse: u128,
    pub l1_unlocked_circulating_pulse: u128,
    pub l1_vesting_locked_pulse: u128,
    pub l1_bridge_vault_locked_pulse: u128,
    pub w_takt_base_supply_pulse: u128,
    /// Non-miner institutional / operational role balances (informational subset of L1 unlocked).
    pub pool_liquidity_takt_pulse: u128,
    pub treasury_vault_pulse: u128,
    pub exchange_custody_pulse: u128,
}

impl EconomicSupplyLedger {
    pub fn from_emission(
        gross_minted_pulse: u128,
        unlocked_emission_pulse: u128,
        locked_vesting_pulse: u128,
        fee_burned_pulse: u128,
    ) -> Result<Self> {
        if unlocked_emission_pulse + locked_vesting_pulse != gross_minted_pulse {
            return Err(EconomicsError::AccountingInvariantViolation(format!(
                "unlocked ({unlocked_emission_pulse}) + locked ({locked_vesting_pulse}) != gross ({gross_minted_pulse})"
            )));
        }
        let l1_unlocked = unlocked_emission_pulse.saturating_sub(fee_burned_pulse);
        Ok(Self {
            gross_minted_pulse,
            total_fee_burned_pulse: fee_burned_pulse,
            l1_unlocked_circulating_pulse: l1_unlocked,
            l1_vesting_locked_pulse: locked_vesting_pulse,
            l1_bridge_vault_locked_pulse: 0,
            w_takt_base_supply_pulse: 0,
            pool_liquidity_takt_pulse: 0,
            treasury_vault_pulse: locked_vesting_pulse,
            exchange_custody_pulse: 0,
        })
    }

    /// Locks `amount_pulse` in the L1 `BridgeVault` and mints 1:1 `wTAKT` on Base.
    /// Does NOT inflate `effective_economic_circulating_pulse()`.
    pub fn bridge_lock_and_mint_wtakt(&mut self, amount_pulse: u128) -> Result<()> {
        if amount_pulse > self.l1_unlocked_circulating_pulse {
            return Err(EconomicsError::AccountingInvariantViolation(format!(
                "cannot bridge {amount_pulse} pulse: only {} L1 unlocked available",
                self.l1_unlocked_circulating_pulse
            )));
        }
        self.l1_unlocked_circulating_pulse -= amount_pulse;
        self.l1_bridge_vault_locked_pulse += amount_pulse;
        self.w_takt_base_supply_pulse += amount_pulse;
        self.verify_invariants()
    }

    /// Burns `amount_pulse` `wTAKT` on Base and unlocks 1:1 TAKT from the L1 `BridgeVault`.
    pub fn bridge_burn_wtakt_and_unlock(&mut self, amount_pulse: u128) -> Result<()> {
        if amount_pulse > self.w_takt_base_supply_pulse {
            return Err(EconomicsError::AccountingInvariantViolation(format!(
                "cannot burn {amount_pulse} wTAKT: Base supply is {}",
                self.w_takt_base_supply_pulse
            )));
        }
        self.w_takt_base_supply_pulse -= amount_pulse;
        self.l1_bridge_vault_locked_pulse -= amount_pulse;
        self.l1_unlocked_circulating_pulse += amount_pulse;
        self.verify_invariants()
    }

    /// Effective economic circulating supply across L1 + Base (NO double-counting of BridgeVault!).
    pub fn effective_economic_circulating_pulse(&self) -> u128 {
        self.l1_unlocked_circulating_pulse + self.w_takt_base_supply_pulse
    }

    /// Naive double-counted total (returned solely to assert and prevent double-counting in audits).
    pub fn naive_double_counted_supply_pulse(&self) -> u128 {
        self.l1_unlocked_circulating_pulse
            + self.l1_bridge_vault_locked_pulse
            + self.w_takt_base_supply_pulse
    }

    /// Verifies bridge collateralization and total supply conservation.
    pub fn verify_invariants(&self) -> Result<()> {
        if self.w_takt_base_supply_pulse > self.l1_bridge_vault_locked_pulse {
            return Err(EconomicsError::BridgeReserveUndercollateralized {
                w_takt_pulse: self.w_takt_base_supply_pulse,
                bridge_reserve_pulse: self.l1_bridge_vault_locked_pulse,
            });
        }
        let accounted_liquid_and_locked = self.l1_unlocked_circulating_pulse
            + self.l1_bridge_vault_locked_pulse
            + self.l1_vesting_locked_pulse;
        let expected_after_burn = self
            .gross_minted_pulse
            .saturating_sub(self.total_fee_burned_pulse);
        if accounted_liquid_and_locked != expected_after_burn {
            return Err(EconomicsError::AccountingInvariantViolation(format!(
                "L1 total ({accounted_liquid_and_locked}) != gross - burned ({expected_after_burn})"
            )));
        }
        Ok(())
    }
}
