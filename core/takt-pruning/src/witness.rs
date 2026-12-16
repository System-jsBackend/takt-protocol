use crate::error::PruningError;
use crate::snapshot::StateSnapshot;
use serde::{Deserialize, Serialize};
use takt_core::ChainState;
use takt_state_tree::{
    decode_hex_32, verify_account_proof_against_state_root_v2, AccountProof, TaktStateTree,
};

/// Refreshed account witness anchored to a specific `state_root_v2` height.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdatedWitness {
    pub address: String,
    pub height: u64,
    pub state_root_v2: String,
    pub smt_root_v2: String,
    pub proof: AccountProof,
}

/// Refreshes and verifies SMT witnesses after state transitions, pruning, or snapshot sync.
pub struct WitnessUpdater;

impl WitnessUpdater {
    /// Generates and self-verifies an updated `AccountProof` witness for `address` at `tree.height`.
    pub fn update_account_witness(
        tree: &TaktStateTree,
        state: &ChainState,
        address: &str,
    ) -> Result<UpdatedWitness, PruningError> {
        let account = state.accounts.get(address);
        let proof = tree.get_account_proof(address, account)?;
        let witness = UpdatedWitness {
            address: address.to_string(),
            height: tree.height,
            state_root_v2: tree.state_root_v2_hex(),
            smt_root_v2: tree.smt_root_hex(),
            proof,
        };
        if !Self::verify_witness(&witness, &tree.state_root_v2_hex())? {
            return Err(PruningError::WitnessUpdateFailed {
                address: address.to_string(),
                reason: "newly generated witness failed state_root_v2 verification".to_string(),
            });
        }
        Ok(witness)
    }

    /// Batch-updates witnesses for `addresses` from a verified `StateSnapshot`.
    pub fn update_from_snapshot(
        snapshot: &StateSnapshot,
        addresses: &[&str],
    ) -> Result<Vec<UpdatedWitness>, PruningError> {
        let tree = TaktStateTree::from_chain_state(&snapshot.chain_state)?;
        if tree.state_root_v2_hex() != snapshot.state_root_v2 {
            return Err(PruningError::StateRootV2Mismatch {
                expected: snapshot.state_root_v2.clone(),
                got: tree.state_root_v2_hex(),
            });
        }
        let mut out = Vec::with_capacity(addresses.len());
        for addr in addresses {
            out.push(Self::update_account_witness(
                &tree,
                &snapshot.chain_state,
                addr,
            )?);
        }
        Ok(out)
    }

    /// Verifies an `UpdatedWitness` against an independently trusted `state_root_v2` hex string.
    pub fn verify_witness(
        witness: &UpdatedWitness,
        trusted_state_root_v2_hex: &str,
    ) -> Result<bool, PruningError> {
        let trusted_v2 = decode_hex_32(trusted_state_root_v2_hex)?;
        let claimed_smt = decode_hex_32(&witness.proof.smt_root_v2)?;
        let proof_bytes = hex::decode(&witness.proof.proof_hex)?;
        let balance_pulse: u128 =
            witness
                .proof
                .balance_pulse
                .parse()
                .map_err(|_| PruningError::WitnessUpdateFailed {
                    address: witness.address.clone(),
                    reason: "invalid balance_pulse in AccountProof".to_string(),
                })?;
        let total_minted: u128 = witness.proof.total_minted_pulse.parse().map_err(|_| {
            PruningError::WitnessUpdateFailed {
                address: witness.address.clone(),
                reason: "invalid total_minted_pulse in AccountProof".to_string(),
            }
        })?;
        let total_burned: u128 = witness.proof.total_burned_pulse.parse().map_err(|_| {
            PruningError::WitnessUpdateFailed {
                address: witness.address.clone(),
                reason: "invalid total_burned_pulse in AccountProof".to_string(),
            }
        })?;

        let valid = verify_account_proof_against_state_root_v2(
            &witness.address,
            balance_pulse,
            witness.proof.nonce,
            Some(witness.proof.exists),
            &proof_bytes,
            &claimed_smt,
            total_minted,
            total_burned,
            &trusted_v2,
        )?;
        Ok(valid)
    }
}
