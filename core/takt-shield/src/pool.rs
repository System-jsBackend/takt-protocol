use crate::confidential::{
    compute_confidential_transfer_sighash, ConfidentialTransferTx, EncryptedNotePayload,
    ValueCommitment,
};
use crate::error::ShieldError;
use crate::keys::{Nullifier, SpendingKey};
use crate::note::{Note, NoteCommitment};
use crate::tree::{IncrementalCommitmentTree, Witness};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;
use takt_core::constants::MAINNET_CHAIN_ID;
use takt_core::crypto::{sha3_256, verify_signature};
use takt_core::SupplyConservationSnapshot;

/// Domain separator for shielded-to-shielded spend authorization sighashes.
pub const DOMAIN_SPEND_AUTH: &[u8] = b"TAKT_SHIELD_V1:SPEND_AUTH:";

/// Domain separator for shielded-to-transparent unshield authorization sighashes.
pub const DOMAIN_UNSHIELD_AUTH: &[u8] = b"TAKT_SHIELD_V1:UNSHIELD_AUTH:";

/// Set of spent nullifiers preventing double-spends.
#[derive(Debug, Clone, Default)]
pub struct NullifierSet {
    spent: HashSet<Nullifier>,
}

impl NullifierSet {
    pub fn new() -> Self {
        Self {
            spent: HashSet::new(),
        }
    }

    pub fn contains(&self, nullifier: &Nullifier) -> bool {
        self.spent.contains(nullifier)
    }

    pub fn insert(&mut self, nullifier: Nullifier) -> bool {
        self.spent.insert(nullifier)
    }

    pub fn len(&self) -> usize {
        self.spent.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }
}

/// Authorized input for a shielded transfer or unshield operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpendInput {
    pub note: Note,
    pub witness: Witness,
    pub nullifier: Nullifier,
    pub anchor: [u8; 32],
    pub public_key: Vec<u8>,
    pub spend_auth_sig: Vec<u8>,
}

/// Computes the domain-separated sighash for a shielded-to-shielded transfer.
pub fn compute_transfer_sighash(
    chain_id: u64,
    anchor: &[u8; 32],
    nullifiers: &[Nullifier],
    output_commitments: &[NoteCommitment],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_SPEND_AUTH);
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
    hasher.finalize().into()
}

/// Computes the domain-separated sighash for an unshield operation.
pub fn compute_unshield_sighash(
    chain_id: u64,
    anchor: &[u8; 32],
    nullifier: &Nullifier,
    amount_pulse: u128,
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_UNSHIELD_AUTH);
    hasher.update(chain_id.to_le_bytes());
    hasher.update(anchor);
    hasher.update(nullifier.as_bytes());
    hasher.update(amount_pulse.to_le_bytes());
    hasher.finalize().into()
}

/// Helper to construct a signed `SpendInput` for a shielded transfer.
pub fn build_transfer_input(
    sk: &SpendingKey,
    chain_id: u64,
    note: Note,
    witness: Witness,
    anchor: [u8; 32],
    all_nullifiers: &[Nullifier],
    output_commitments: &[NoteCommitment],
) -> Result<SpendInput, ShieldError> {
    let cm = note.commitment()?;
    let nullifier = sk.derive_nullifier(&cm, witness.position);
    let sighash = compute_transfer_sighash(chain_id, &anchor, all_nullifiers, output_commitments);
    let spend_auth_sig = sk.authorize_spend(&sighash)?;
    Ok(SpendInput {
        note,
        witness,
        nullifier,
        anchor,
        public_key: sk.public_key().to_vec(),
        spend_auth_sig,
    })
}

/// Helper to construct a signed `SpendInput` for an unshield operation.
pub fn build_unshield_input(
    sk: &SpendingKey,
    chain_id: u64,
    note: Note,
    witness: Witness,
    anchor: [u8; 32],
    amount_pulse: u128,
) -> Result<SpendInput, ShieldError> {
    let cm = note.commitment()?;
    let nullifier = sk.derive_nullifier(&cm, witness.position);
    let sighash = compute_unshield_sighash(chain_id, &anchor, &nullifier, amount_pulse);
    let spend_auth_sig = sk.authorize_spend(&sighash)?;
    Ok(SpendInput {
        note,
        witness,
        nullifier,
        anchor,
        public_key: sk.public_key().to_vec(),
        spend_auth_sig,
    })
}

#[derive(Debug, Clone)]
struct PoolCheckpoint {
    height: u64,
    nullifiers: NullifierSet,
    supply: SupplyConservationSnapshot,
    valid_anchors: HashSet<[u8; 32]>,
}

/// Isolated testnet/sandbox shielded pool maintaining note commitments,
/// spent nullifiers, and exact supply conservation.
#[derive(Debug, Clone)]
pub struct ShieldedPool {
    chain_id: u64,
    tree: IncrementalCommitmentTree,
    nullifiers: NullifierSet,
    supply: SupplyConservationSnapshot,
    valid_anchors: HashSet<[u8; 32]>,
    checkpoints: Vec<PoolCheckpoint>,
}

impl ShieldedPool {
    /// Creates an isolated shielded pool for `chain_id`.
    ///
    /// Rejects `MAINNET_CHAIN_ID` (71400) so the Phase 3 prototype can only run on
    /// `TESTNET_CHAIN_ID` (71401) or custom sandbox chain IDs.
    pub fn new(chain_id: u64) -> Result<Self, ShieldError> {
        Self::with_transparent_supply(chain_id, 0)
    }

    /// Creates an isolated shielded pool initialized with `transparent_supply_pulse`
    /// (and `total_minted_pulse = transparent_supply_pulse`).
    pub fn with_transparent_supply(
        chain_id: u64,
        transparent_supply_pulse: u128,
    ) -> Result<Self, ShieldError> {
        if chain_id == MAINNET_CHAIN_ID {
            return Err(ShieldError::MainnetForbidden(chain_id));
        }
        let tree = IncrementalCommitmentTree::new();
        let mut valid_anchors = HashSet::new();
        valid_anchors.insert(tree.root());
        let supply = SupplyConservationSnapshot {
            transparent_supply_pulse,
            shielded_pool_pulse: 0,
            total_minted_pulse: transparent_supply_pulse,
            total_burned_pulse: 0,
        };
        Ok(Self {
            chain_id,
            tree,
            nullifiers: NullifierSet::new(),
            supply,
            valid_anchors,
            checkpoints: Vec::new(),
        })
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn tree(&self) -> &IncrementalCommitmentTree {
        &self.tree
    }

    pub fn nullifiers(&self) -> &NullifierSet {
        &self.nullifiers
    }

    pub fn supply(&self) -> SupplyConservationSnapshot {
        self.supply
    }

    pub fn current_root(&self) -> [u8; 32] {
        self.tree.root()
    }

    /// Generates a Merkle witness for a committed note at `position`.
    pub fn witness(&self, position: u64) -> Result<Witness, ShieldError> {
        self.tree.witness(position)
    }

    /// Moves `amount_pulse` from transparent supply into the shielded pool by committing `output_note`.
    pub fn shield(
        &mut self,
        amount_pulse: u128,
        output_note: Note,
    ) -> Result<(u64, NoteCommitment), ShieldError> {
        if amount_pulse == 0 {
            return Err(ShieldError::ZeroAmount);
        }
        if output_note.value_pulse != amount_pulse {
            return Err(ShieldError::ValueMismatch {
                inputs_pulse: amount_pulse,
                outputs_pulse: output_note.value_pulse,
            });
        }
        if self.supply.transparent_supply_pulse < amount_pulse {
            return Err(ShieldError::InsufficientTransparentSupply {
                available: self.supply.transparent_supply_pulse,
                requested: amount_pulse,
            });
        }

        let cm = output_note.commitment()?;
        let new_transparent = self
            .supply
            .transparent_supply_pulse
            .checked_sub(amount_pulse)
            .ok_or(ShieldError::ArithmeticOverflow)?;
        let new_shielded = self
            .supply
            .shielded_pool_pulse
            .checked_add(amount_pulse)
            .ok_or(ShieldError::ArithmeticOverflow)?;

        let pos = self.tree.append(cm)?;
        self.valid_anchors.insert(self.tree.root());
        self.supply.transparent_supply_pulse = new_transparent;
        self.supply.shielded_pool_pulse = new_shielded;

        if !self.supply.is_conserved() {
            return Err(ShieldError::SupplyConservationViolated);
        }

        Ok((pos, cm))
    }

    /// Executes a shielded-to-shielded transfer consuming `inputs` and creating `outputs`.
    ///
    /// Enforces Merkle membership, double-spend rejection, ML-DSA-65 spend authorization,
    /// and exact value conservation (`sum(inputs) == sum(outputs)`).
    pub fn transfer_shielded(
        &mut self,
        inputs: Vec<SpendInput>,
        outputs: Vec<Note>,
    ) -> Result<Vec<(u64, NoteCommitment)>, ShieldError> {
        if inputs.is_empty() {
            return Err(ShieldError::EmptyInputs);
        }
        if outputs.is_empty() {
            return Err(ShieldError::EmptyOutputs);
        }

        let mut output_commitments = Vec::with_capacity(outputs.len());
        let mut outputs_pulse: u128 = 0;
        for out in &outputs {
            outputs_pulse = outputs_pulse
                .checked_add(out.value_pulse)
                .ok_or(ShieldError::ArithmeticOverflow)?;
            output_commitments.push(out.commitment()?);
        }

        let tx_anchor = inputs[0].anchor;
        if !self.valid_anchors.contains(&tx_anchor) {
            return Err(ShieldError::UnknownAnchor);
        }

        let mut tx_nullifiers = Vec::with_capacity(inputs.len());
        let mut seen_in_tx = HashSet::with_capacity(inputs.len());
        for inp in &inputs {
            if inp.anchor != tx_anchor {
                return Err(ShieldError::UnknownAnchor);
            }
            if !seen_in_tx.insert(inp.nullifier) {
                return Err(ShieldError::DuplicateNullifierInTx(inp.nullifier.to_hex()));
            }
            if self.nullifiers.contains(&inp.nullifier) {
                return Err(ShieldError::DoubleSpend(inp.nullifier.to_hex()));
            }
            tx_nullifiers.push(inp.nullifier);
        }

        let sighash = compute_transfer_sighash(
            self.chain_id,
            &tx_anchor,
            &tx_nullifiers,
            &output_commitments,
        );

        let mut inputs_pulse: u128 = 0;
        for inp in &inputs {
            let cm = inp.note.commitment()?;
            if cm != inp.witness.leaf {
                return Err(ShieldError::InvalidCommitment);
            }
            if !inp.witness.verify(&inp.anchor) {
                return Err(ShieldError::InvalidWitness);
            }
            if sha3_256(&inp.public_key) != inp.note.owner_pk_hash {
                return Err(ShieldError::PublicKeyMismatch);
            }
            if !verify_signature(&sighash, &inp.spend_auth_sig, &inp.public_key) {
                return Err(ShieldError::InvalidSpendSignature);
            }
            inputs_pulse = inputs_pulse
                .checked_add(inp.note.value_pulse)
                .ok_or(ShieldError::ArithmeticOverflow)?;
        }

        if inputs_pulse != outputs_pulse {
            return Err(ShieldError::ValueMismatch {
                inputs_pulse,
                outputs_pulse,
            });
        }

        for nf in tx_nullifiers {
            self.nullifiers.insert(nf);
        }
        let mut appended = Vec::with_capacity(output_commitments.len());
        for cm in output_commitments {
            let pos = self.tree.append(cm)?;
            self.valid_anchors.insert(self.tree.root());
            appended.push((pos, cm));
        }

        if !self.supply.is_conserved() {
            return Err(ShieldError::SupplyConservationViolated);
        }

        Ok(appended)
    }

    /// Executes a confidential shielded-to-shielded transfer using `EncryptedNotePayload`s
    /// and blinded SHA3-256 `ValueCommitment`s (`ConfidentialCommitmentBackend` flow).
    ///
    /// - Hides output `owner_pk_hash`, `rcm`, and `memo` inside `EncryptedNotePayload` ciphertext
    ///   (decryptable only by the recipient's `IncomingViewingKey`).
    /// - Enforces Merkle membership, double-spend nullifier rejection, ML-DSA-65 spend
    ///   authorization, `ValueCommitment` opening validity, and exact supply conservation
    ///   (`transparent + shielded + burned == minted`).
    /// - Explicitly non-ZK (`IS_ZERO_KNOWLEDGE = false`): no ZK range circuit yet.
    pub fn transfer_confidential(
        &mut self,
        tx: &ConfidentialTransferTx,
    ) -> Result<Vec<(u64, EncryptedNotePayload)>, ShieldError> {
        if tx.inputs.is_empty() {
            return Err(ShieldError::EmptyInputs);
        }
        if tx.outputs.is_empty() {
            return Err(ShieldError::EmptyOutputs);
        }
        if !self.valid_anchors.contains(&tx.anchor) {
            return Err(ShieldError::UnknownAnchor);
        }

        let mut output_commitments = Vec::with_capacity(tx.outputs.len());
        let mut output_value_commitments = Vec::with_capacity(tx.outputs.len());
        let mut outputs_pulse: u128 = 0;
        for out in &tx.outputs {
            if !out.encrypted_payload.value_commitment.verify(
                out.value_opening.value_pulse,
                &out.value_opening.vcm_blinding,
            ) {
                return Err(ShieldError::InvalidValueCommitment);
            }
            outputs_pulse = outputs_pulse
                .checked_add(out.value_opening.value_pulse)
                .ok_or(ShieldError::ArithmeticOverflow)?;
            output_commitments.push(out.encrypted_payload.commitment);
            output_value_commitments.push(out.encrypted_payload.value_commitment);
        }

        let mut tx_nullifiers = Vec::with_capacity(tx.inputs.len());
        let mut seen_in_tx = HashSet::with_capacity(tx.inputs.len());
        for inp in &tx.inputs {
            if inp.anchor != tx.anchor {
                return Err(ShieldError::UnknownAnchor);
            }
            if !seen_in_tx.insert(inp.nullifier) {
                return Err(ShieldError::DuplicateNullifierInTx(inp.nullifier.to_hex()));
            }
            if self.nullifiers.contains(&inp.nullifier) {
                return Err(ShieldError::DoubleSpend(inp.nullifier.to_hex()));
            }
            tx_nullifiers.push(inp.nullifier);
        }

        let sighash = compute_confidential_transfer_sighash(
            self.chain_id,
            &tx.anchor,
            &tx_nullifiers,
            &output_commitments,
            &output_value_commitments,
        );

        let mut inputs_pulse: u128 = 0;
        for inp in &tx.inputs {
            let cm = inp.note.commitment()?;
            if cm != inp.note_commitment || cm != inp.witness.leaf {
                return Err(ShieldError::InvalidCommitment);
            }
            let expected_vcm = ValueCommitment::commit(inp.note.value_pulse, &inp.vcm_blinding);
            if expected_vcm != inp.value_commitment {
                return Err(ShieldError::InvalidValueCommitment);
            }
            if !inp.witness.verify(&inp.anchor) {
                return Err(ShieldError::InvalidWitness);
            }
            if sha3_256(&inp.public_key) != inp.note.owner_pk_hash {
                return Err(ShieldError::PublicKeyMismatch);
            }
            if !verify_signature(&sighash, &inp.spend_auth_sig, &inp.public_key) {
                return Err(ShieldError::InvalidSpendSignature);
            }
            inputs_pulse = inputs_pulse
                .checked_add(inp.note.value_pulse)
                .ok_or(ShieldError::ArithmeticOverflow)?;
        }

        if inputs_pulse != outputs_pulse {
            return Err(ShieldError::ValueMismatch {
                inputs_pulse,
                outputs_pulse,
            });
        }

        for nf in tx_nullifiers {
            self.nullifiers.insert(nf);
        }
        let mut appended = Vec::with_capacity(tx.outputs.len());
        for out in &tx.outputs {
            let pos = self.tree.append(out.encrypted_payload.commitment)?;
            self.valid_anchors.insert(self.tree.root());
            appended.push((pos, out.encrypted_payload.clone()));
        }

        if !self.supply.is_conserved() {
            return Err(ShieldError::SupplyConservationViolated);
        }

        Ok(appended)
    }

    /// Moves `amount_pulse` from the shielded pool back to transparent supply by spending `input`.
    pub fn unshield(&mut self, input: SpendInput, amount_pulse: u128) -> Result<(), ShieldError> {
        if amount_pulse == 0 {
            return Err(ShieldError::ZeroAmount);
        }
        if input.note.value_pulse != amount_pulse {
            return Err(ShieldError::ValueMismatch {
                inputs_pulse: input.note.value_pulse,
                outputs_pulse: amount_pulse,
            });
        }
        if !self.valid_anchors.contains(&input.anchor) {
            return Err(ShieldError::UnknownAnchor);
        }
        if self.nullifiers.contains(&input.nullifier) {
            return Err(ShieldError::DoubleSpend(input.nullifier.to_hex()));
        }
        let cm = input.note.commitment()?;
        if cm != input.witness.leaf {
            return Err(ShieldError::InvalidCommitment);
        }
        if !input.witness.verify(&input.anchor) {
            return Err(ShieldError::InvalidWitness);
        }
        if sha3_256(&input.public_key) != input.note.owner_pk_hash {
            return Err(ShieldError::PublicKeyMismatch);
        }

        let sighash =
            compute_unshield_sighash(self.chain_id, &input.anchor, &input.nullifier, amount_pulse);
        if !verify_signature(&sighash, &input.spend_auth_sig, &input.public_key) {
            return Err(ShieldError::InvalidSpendSignature);
        }

        if self.supply.shielded_pool_pulse < amount_pulse {
            return Err(ShieldError::InsufficientShieldedSupply {
                available: self.supply.shielded_pool_pulse,
                requested: amount_pulse,
            });
        }

        let new_shielded = self
            .supply
            .shielded_pool_pulse
            .checked_sub(amount_pulse)
            .ok_or(ShieldError::ArithmeticOverflow)?;
        let new_transparent = self
            .supply
            .transparent_supply_pulse
            .checked_add(amount_pulse)
            .ok_or(ShieldError::ArithmeticOverflow)?;

        self.nullifiers.insert(input.nullifier);
        self.supply.shielded_pool_pulse = new_shielded;
        self.supply.transparent_supply_pulse = new_transparent;

        if !self.supply.is_conserved() {
            return Err(ShieldError::SupplyConservationViolated);
        }

        Ok(())
    }

    /// Records a reorg checkpoint at `height`.
    pub fn checkpoint(&mut self, height: u64) -> Result<(), ShieldError> {
        self.tree.checkpoint(height)?;
        self.checkpoints.push(PoolCheckpoint {
            height,
            nullifiers: self.nullifiers.clone(),
            supply: self.supply,
            valid_anchors: self.valid_anchors.clone(),
        });
        Ok(())
    }

    /// Rolls the entire pool state (tree, nullifiers, anchors, supply) back to `height`.
    pub fn rollback_to(&mut self, height: u64) -> Result<(), ShieldError> {
        let cp_idx = self
            .checkpoints
            .iter()
            .position(|cp| cp.height == height)
            .ok_or(ShieldError::CheckpointNotFound(height))?;
        self.tree.rollback_to(height)?;
        let cp = self.checkpoints[cp_idx].clone();
        self.nullifiers = cp.nullifiers;
        self.supply = cp.supply;
        self.valid_anchors = cp.valid_anchors;
        self.checkpoints.truncate(cp_idx + 1);
        Ok(())
    }

    /// Returns `true` if `nullifier` has already been spent.
    pub fn is_nullifier_spent(&self, nullifier: &Nullifier) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Verifies exact conservation across transparent + shielded + burned == minted.
    pub fn verify_supply_conservation(
        &self,
        transparent_supply_pulse: u128,
        total_minted_pulse: u128,
        total_burned_pulse: u128,
    ) -> bool {
        let snap = SupplyConservationSnapshot {
            transparent_supply_pulse,
            shielded_pool_pulse: self.supply.shielded_pool_pulse,
            total_minted_pulse,
            total_burned_pulse,
        };
        snap.is_conserved()
    }
}

/// Phase 3 prototype confidentiality backend.
///
/// Explicitly discloses `IS_ZERO_KNOWLEDGE = false`: amounts and recipients are NOT hidden
/// behind a ZK-SNARK/STARK circuit in this prototype; only ML-DSA-65 spend authorization and
/// SHA3-256 commitments/nullifiers are enforced.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransparentPrototypeBackend;

impl takt_core::core2::ShieldedConfidentialityBackend for TransparentPrototypeBackend {
    const BACKEND_NAME: &'static str = "transparent-prototype-sha3-mldsa65";
    const IS_ZERO_KNOWLEDGE: bool = false;
    const IS_POST_QUANTUM: bool = true;

    fn verify_confidentiality_proof(&self, _public_inputs: &[u8], proof_bytes: &[u8]) -> bool {
        // No ZK proof is claimed; only empty/non-forged placeholder is accepted in prototype mode.
        proof_bytes.is_empty()
    }
}
