use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use takt_core::constants::FEE_BURN_BPS;
use takt_core::core2::{ProofVersion, VerificationKeyId};
use takt_core::crypto::{derive_address_from_pubkey, verify_signature};
use takt_core::wire::TxPayload;
use takt_state_tree::{compute_state_commitment_v2, verify_account_proof_against_state_root_v2};

use crate::types::{
    compute_fold_chain_digest, compute_tx_commitment, AccountStateWitness, FoldError, ProofBackend,
    ProofVerifier, RecursiveProofBundle, StateTransitionInput, StateTransitionOutput,
    StateTransitionProof, TransitionPublicInputs,
};

pub const DETERMINISTIC_VK_ID: &str = "takt-fold-deterministic-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeterministicWitnessPayload {
    input: StateTransitionInput,
}

/// Honest, non-ZK deterministic state-transition execution & verification backend.
///
/// Executes and verifies:
/// - Prior SMT account membership/non-membership against `previous_state_root`
/// - ML-DSA-65 transfer authorization and `chain_id` binding
/// - Balance and nonce invariants
/// - Exact supply conservation (`sum_prior + minted_delta == sum_post + burned_delta`)
/// - Post-transition SMT membership and `next_state_root` commitment
/// - Consecutive block chaining/folding metadata
///
/// `IS_CRYPTOGRAPHIC_ZK_STARK` and `IS_RECURSIVE_STARK` are both `false`.
#[derive(Debug, Clone, Default)]
pub struct DeterministicTransitionBackend;

impl DeterministicTransitionBackend {
    pub fn new() -> Self {
        Self
    }

    fn execute_and_verify(
        input: &StateTransitionInput,
    ) -> Result<StateTransitionOutput, FoldError> {
        let pub_in = &input.public_inputs;

        // 1. Verify prior state root commitment.
        let expected_prev_root = compute_state_commitment_v2(
            &input.previous_smt_root,
            input.prev_total_minted,
            input.prev_total_burned,
        );
        if expected_prev_root != pub_in.previous_state_root {
            return Err(FoldError::StateRootMismatch {
                expected: hex::encode(expected_prev_root),
                actual: hex::encode(pub_in.previous_state_root),
            });
        }

        // 2. Verify transaction commitment.
        let expected_tx_commit = compute_tx_commitment(&input.transactions)?;
        if expected_tx_commit != pub_in.tx_commitment {
            return Err(FoldError::PublicInputsMismatch(format!(
                "tx_commitment mismatch: expected {}, got {}",
                hex::encode(expected_tx_commit),
                hex::encode(pub_in.tx_commitment)
            )));
        }

        // 3. Verify prior account SMT proofs and load initial state.
        let mut accounts: HashMap<String, (u128, u64)> =
            HashMap::with_capacity(input.prior_accounts.len());
        let mut sum_prior: u128 = 0;

        for w in &input.prior_accounts {
            if accounts.contains_key(&w.address) {
                return Err(FoldError::PriorStateMembershipFailed(format!(
                    "duplicate prior account witness for {}",
                    w.address
                )));
            }
            let ok = verify_account_proof_against_state_root_v2(
                &w.address,
                w.balance_pulse,
                w.nonce,
                Some(w.exists),
                &w.smt_proof_bytes,
                &input.previous_smt_root,
                input.prev_total_minted,
                input.prev_total_burned,
                &pub_in.previous_state_root,
            )
            .map_err(|e| FoldError::PriorStateMembershipFailed(e.to_string()))?;

            if !ok {
                return Err(FoldError::PriorStateMembershipFailed(w.address.clone()));
            }

            sum_prior = sum_prior.checked_add(w.balance_pulse).ok_or_else(|| {
                FoldError::SupplyConservationViolated("prior sum overflow".into())
            })?;
            accounts.insert(w.address.clone(), (w.balance_pulse, w.nonce));
        }

        // 4. Execute transactions with ML-DSA-65 verification, balance/nonce checks, and fee burn.
        let mut total_fees: u128 = 0;
        let mut burned_delta: u128 = 0;
        let mut total_miner_fees: u128 = 0;

        for tx in &input.transactions {
            if tx.chain_id != pub_in.chain_id {
                return Err(FoldError::PublicInputsMismatch(format!(
                    "tx chain_id {} != input chain_id {}",
                    tx.chain_id, pub_in.chain_id
                )));
            }

            let (sender, recipient, amount_str, fee_str) = match &tx.payload {
                TxPayload::Transfer {
                    sender,
                    recipient,
                    amount_pulse,
                    fee_pulse,
                } => (sender, recipient, amount_pulse, fee_pulse),
                _ => {
                    return Err(FoldError::InvalidExecution(
                        "only Transfer transactions are supported in deterministic fold".into(),
                    ))
                }
            };

            let amount: u128 = amount_str
                .parse()
                .map_err(|_| FoldError::InvalidExecution("invalid amount_pulse".into()))?;
            let fee: u128 = fee_str
                .parse()
                .map_err(|_| FoldError::InvalidExecution("invalid fee_pulse".into()))?;

            let pk_bytes = hex::decode(&tx.public_key_hex)
                .map_err(|e| FoldError::InvalidSignature(e.to_string()))?;
            let sig_bytes = hex::decode(&tx.signature_hex)
                .map_err(|e| FoldError::InvalidSignature(e.to_string()))?;

            let derived_addr = derive_address_from_pubkey(&pk_bytes)
                .map_err(|e| FoldError::InvalidSignature(e.to_string()))?;
            if &derived_addr != sender {
                return Err(FoldError::InvalidSignature(format!(
                    "pubkey derives {} but tx sender is {}",
                    derived_addr, sender
                )));
            }

            let preimage = tx
                .signing_preimage()
                .map_err(|e| FoldError::InvalidSignature(e.to_string()))?;
            if !verify_signature(&preimage, &sig_bytes, &pk_bytes) {
                return Err(FoldError::InvalidSignature(format!(
                    "ML-DSA-65 signature verification failed for sender {}",
                    sender
                )));
            }

            let (sender_bal, sender_nonce) = accounts
                .get(sender)
                .copied()
                .ok_or_else(|| FoldError::PriorStateMembershipFailed(sender.clone()))?;

            if sender_nonce != tx.nonce {
                return Err(FoldError::InvalidExecution(format!(
                    "nonce mismatch for {}: expected {}, got {}",
                    sender, sender_nonce, tx.nonce
                )));
            }

            let total_debit = amount
                .checked_add(fee)
                .ok_or_else(|| FoldError::InvalidExecution("amount + fee overflow".into()))?;
            if sender_bal < total_debit {
                return Err(FoldError::InvalidExecution(format!(
                    "insufficient balance for {}: {} < {}",
                    sender, sender_bal, total_debit
                )));
            }

            let new_sender_bal = sender_bal - total_debit;
            let new_sender_nonce = sender_nonce
                .checked_add(1)
                .ok_or_else(|| FoldError::InvalidExecution("nonce overflow".into()))?;
            accounts.insert(sender.clone(), (new_sender_bal, new_sender_nonce));

            let (recip_bal, recip_nonce) = accounts
                .get(recipient)
                .copied()
                .ok_or_else(|| FoldError::PriorStateMembershipFailed(recipient.clone()))?;
            let new_recip_bal = recip_bal
                .checked_add(amount)
                .ok_or_else(|| FoldError::InvalidExecution("recipient balance overflow".into()))?;
            accounts.insert(recipient.clone(), (new_recip_bal, recip_nonce));

            let burned = fee
                .checked_mul(FEE_BURN_BPS)
                .map(|v| v / 10_000)
                .ok_or_else(|| FoldError::SupplyConservationViolated("fee burn overflow".into()))?;
            let miner_fee = fee - burned;

            total_fees = total_fees.checked_add(fee).ok_or_else(|| {
                FoldError::SupplyConservationViolated("total_fees overflow".into())
            })?;
            burned_delta = burned_delta.checked_add(burned).ok_or_else(|| {
                FoldError::SupplyConservationViolated("burned_delta overflow".into())
            })?;
            total_miner_fees = total_miner_fees.checked_add(miner_fee).ok_or_else(|| {
                FoldError::SupplyConservationViolated("miner_fees overflow".into())
            })?;
        }

        // 5. Credit coinbase reward + non-burned fees.
        let coinbase_credit = input
            .block_reward_pulse
            .checked_add(total_miner_fees)
            .ok_or_else(|| {
                FoldError::SupplyConservationViolated("coinbase credit overflow".into())
            })?;
        if coinbase_credit > 0 {
            let coinbase_addr = input.coinbase_address.as_ref().ok_or_else(|| {
                FoldError::SupplyConservationViolated(
                    "coinbase_address required when reward or miner fees > 0".into(),
                )
            })?;
            let (cb_bal, cb_nonce) = accounts
                .get(coinbase_addr)
                .copied()
                .ok_or_else(|| FoldError::PriorStateMembershipFailed(coinbase_addr.clone()))?;
            let new_cb_bal = cb_bal.checked_add(coinbase_credit).ok_or_else(|| {
                FoldError::SupplyConservationViolated("coinbase balance overflow".into())
            })?;
            accounts.insert(coinbase_addr.clone(), (new_cb_bal, cb_nonce));
        }

        // 6. Supply conservation checks.
        let expected_next_minted = input
            .prev_total_minted
            .checked_add(input.block_reward_pulse)
            .ok_or_else(|| FoldError::SupplyConservationViolated("total_minted overflow".into()))?;
        let expected_next_burned = input
            .prev_total_burned
            .checked_add(burned_delta)
            .ok_or_else(|| FoldError::SupplyConservationViolated("total_burned overflow".into()))?;

        if pub_in.total_minted != expected_next_minted {
            return Err(FoldError::SupplyConservationViolated(format!(
                "total_minted mismatch: expected {}, got {}",
                expected_next_minted, pub_in.total_minted
            )));
        }
        if pub_in.total_burned != expected_next_burned {
            return Err(FoldError::SupplyConservationViolated(format!(
                "total_burned mismatch: expected {}, got {}",
                expected_next_burned, pub_in.total_burned
            )));
        }

        let mut sum_post: u128 = 0;
        for (bal, _) in accounts.values() {
            sum_post = sum_post
                .checked_add(*bal)
                .ok_or_else(|| FoldError::SupplyConservationViolated("post sum overflow".into()))?;
        }
        let lhs = sum_prior
            .checked_add(input.block_reward_pulse)
            .ok_or_else(|| FoldError::SupplyConservationViolated("lhs overflow".into()))?;
        let rhs = sum_post
            .checked_add(burned_delta)
            .ok_or_else(|| FoldError::SupplyConservationViolated("rhs overflow".into()))?;
        if lhs != rhs {
            return Err(FoldError::SupplyConservationViolated(format!(
                "supply equation failed: prior({}) + minted({}) != post({}) + burned({})",
                sum_prior, input.block_reward_pulse, sum_post, burned_delta
            )));
        }

        // 7. Verify post-transition state root & post account SMT proofs.
        let expected_next_root = compute_state_commitment_v2(
            &input.next_smt_root,
            expected_next_minted,
            expected_next_burned,
        );
        if expected_next_root != pub_in.next_state_root {
            return Err(FoldError::StateRootMismatch {
                expected: hex::encode(expected_next_root),
                actual: hex::encode(pub_in.next_state_root),
            });
        }

        if input.post_accounts.len() != accounts.len() {
            return Err(FoldError::PostStateMembershipFailed(format!(
                "post_accounts count {} != expected {}",
                input.post_accounts.len(),
                accounts.len()
            )));
        }

        let mut seen_post = HashSet::with_capacity(input.post_accounts.len());
        for post in &input.post_accounts {
            if !seen_post.insert(post.address.as_str()) {
                return Err(FoldError::PostStateMembershipFailed(format!(
                    "duplicate post witness for {}",
                    post.address
                )));
            }
            let (expected_bal, expected_nonce) = accounts
                .get(&post.address)
                .copied()
                .ok_or_else(|| FoldError::PostStateMembershipFailed(post.address.clone()))?;
            if post.balance_pulse != expected_bal || post.nonce != expected_nonce {
                return Err(FoldError::PostStateMembershipFailed(format!(
                    "post state mismatch for {}: expected ({}, {}), got ({}, {})",
                    post.address, expected_bal, expected_nonce, post.balance_pulse, post.nonce
                )));
            }
            let ok = verify_account_proof_against_state_root_v2(
                &post.address,
                post.balance_pulse,
                post.nonce,
                Some(post.exists),
                &post.smt_proof_bytes,
                &input.next_smt_root,
                expected_next_minted,
                expected_next_burned,
                &pub_in.next_state_root,
            )
            .map_err(|e| FoldError::PostStateMembershipFailed(e.to_string()))?;

            if !ok {
                return Err(FoldError::PostStateMembershipFailed(post.address.clone()));
            }
        }

        Ok(StateTransitionOutput {
            public_inputs: pub_in.clone(),
            public_inputs_digest: pub_in.public_inputs_hash(),
            tx_count: input.transactions.len(),
            total_fees_pulse: total_fees,
            minted_delta_pulse: input.block_reward_pulse,
            burned_delta_pulse: burned_delta,
            supply_conserved: true,
        })
    }
}

impl ProofBackend for DeterministicTransitionBackend {
    const BACKEND_NAME: &'static str = "deterministic-transition-v1";
    const IS_CRYPTOGRAPHIC_ZK_STARK: bool = false;
    const IS_RECURSIVE_STARK: bool = false;

    fn proof_version(&self) -> ProofVersion {
        ProofVersion::V1Experimental
    }

    fn verification_key_id(&self) -> VerificationKeyId {
        VerificationKeyId(DETERMINISTIC_VK_ID.to_string())
    }

    fn prove_transition(
        &self,
        input: &StateTransitionInput,
    ) -> Result<StateTransitionProof, FoldError> {
        let output = Self::execute_and_verify(input)?;
        let witness = DeterministicWitnessPayload {
            input: input.clone(),
        };
        let proof_bytes =
            serde_json::to_vec(&witness).map_err(|e| FoldError::Serialization(e.to_string()))?;

        Ok(StateTransitionProof {
            version: self.proof_version(),
            vk_id: self.verification_key_id(),
            backend_name: Self::BACKEND_NAME.to_string(),
            is_cryptographic_zk_stark: Self::IS_CRYPTOGRAPHIC_ZK_STARK,
            is_recursive_stark: Self::IS_RECURSIVE_STARK,
            dev_mode: false,
            output,
            proof_bytes,
        })
    }

    fn fold_proofs(
        &self,
        proofs: &[StateTransitionProof],
    ) -> Result<RecursiveProofBundle, FoldError> {
        if proofs.is_empty() {
            return Err(FoldError::ChainingFailed(
                "cannot fold an empty slice of proofs".into(),
            ));
        }

        let mut outputs: Vec<StateTransitionOutput> = Vec::with_capacity(proofs.len());
        for (idx, proof) in proofs.iter().enumerate() {
            let verified = self.verify_transition(proof)?;
            if idx > 0 {
                outputs[idx - 1]
                    .public_inputs
                    .verify_chaining(&verified.public_inputs)?;
            }
            outputs.push(verified);
        }

        let output_refs: Vec<&StateTransitionOutput> = outputs.iter().collect();
        let fold_chain_digest = compute_fold_chain_digest(&output_refs);

        Ok(RecursiveProofBundle {
            version: self.proof_version(),
            vk_id: self.verification_key_id(),
            backend_name: Self::BACKEND_NAME.to_string(),
            is_cryptographic_zk_stark: Self::IS_CRYPTOGRAPHIC_ZK_STARK,
            is_recursive_stark: Self::IS_RECURSIVE_STARK,
            depth: proofs.len(),
            initial_public_inputs: outputs[0].public_inputs.clone(),
            final_public_inputs: outputs[outputs.len() - 1].public_inputs.clone(),
            step_proofs: proofs.to_vec(),
            fold_chain_digest,
        })
    }
}

impl ProofVerifier for DeterministicTransitionBackend {
    fn verify_transition(
        &self,
        proof: &StateTransitionProof,
    ) -> Result<StateTransitionOutput, FoldError> {
        if proof.version != self.proof_version() {
            return Err(FoldError::InvalidVersionOrVk(format!(
                "expected {:?}, got {:?}",
                self.proof_version(),
                proof.version
            )));
        }
        if proof.vk_id != self.verification_key_id() {
            return Err(FoldError::InvalidVersionOrVk(format!(
                "expected {:?}, got {:?}",
                self.verification_key_id(),
                proof.vk_id
            )));
        }
        if proof.backend_name != Self::BACKEND_NAME {
            return Err(FoldError::InvalidVersionOrVk(format!(
                "backend_name mismatch: {}",
                proof.backend_name
            )));
        }
        if proof.is_cryptographic_zk_stark || proof.is_recursive_stark {
            return Err(FoldError::InvalidVersionOrVk(
                "deterministic backend cannot claim cryptographic ZK/recursive STARK flags".into(),
            ));
        }

        let witness: DeterministicWitnessPayload = serde_json::from_slice(&proof.proof_bytes)
            .map_err(|e| FoldError::Serialization(e.to_string()))?;

        let computed_output = Self::execute_and_verify(&witness.input)?;
        if computed_output != proof.output {
            return Err(FoldError::PublicInputsMismatch(
                "claimed StateTransitionOutput does not match deterministic re-execution".into(),
            ));
        }
        if proof.output.public_inputs.public_inputs_hash() != proof.output.public_inputs_digest {
            return Err(FoldError::PublicInputsMismatch(
                "public_inputs_digest mismatch".into(),
            ));
        }

        Ok(computed_output)
    }

    fn verify_bundle(
        &self,
        bundle: &RecursiveProofBundle,
    ) -> Result<TransitionPublicInputs, FoldError> {
        if bundle.version != self.proof_version() || bundle.vk_id != self.verification_key_id() {
            return Err(FoldError::InvalidVersionOrVk(
                "bundle version or vk_id mismatch".into(),
            ));
        }
        if bundle.is_cryptographic_zk_stark || bundle.is_recursive_stark {
            return Err(FoldError::InvalidVersionOrVk(
                "deterministic bundle cannot claim cryptographic ZK/recursive STARK flags".into(),
            ));
        }
        if bundle.step_proofs.is_empty() || bundle.depth != bundle.step_proofs.len() {
            return Err(FoldError::ChainingFailed(format!(
                "invalid bundle depth {} for {} step proofs",
                bundle.depth,
                bundle.step_proofs.len()
            )));
        }

        let mut verified_outputs: Vec<StateTransitionOutput> =
            Vec::with_capacity(bundle.step_proofs.len());
        for (idx, step) in bundle.step_proofs.iter().enumerate() {
            let out = self.verify_transition(step)?;
            if idx > 0 {
                verified_outputs[idx - 1]
                    .public_inputs
                    .verify_chaining(&out.public_inputs)?;
            }
            verified_outputs.push(out);
        }

        if verified_outputs[0].public_inputs != bundle.initial_public_inputs {
            return Err(FoldError::PublicInputsMismatch(
                "bundle initial_public_inputs mismatch".into(),
            ));
        }
        if verified_outputs[verified_outputs.len() - 1].public_inputs != bundle.final_public_inputs
        {
            return Err(FoldError::PublicInputsMismatch(
                "bundle final_public_inputs mismatch".into(),
            ));
        }

        let output_refs: Vec<&StateTransitionOutput> = verified_outputs.iter().collect();
        let expected_digest = compute_fold_chain_digest(&output_refs);
        if expected_digest != bundle.fold_chain_digest {
            return Err(FoldError::ChainingFailed(
                "bundle fold_chain_digest mismatch".into(),
            ));
        }

        Ok(bundle.final_public_inputs.clone())
    }
}

/// Helper to build a `SignedTransaction` witness or `AccountStateWitness` cleanly in tests/callers.
pub fn account_witness_from_tree(
    tree: &takt_state_tree::TaktStateTree,
    address: &str,
    account: Option<&takt_core::AccountState>,
) -> Result<AccountStateWitness, FoldError> {
    let proof = tree
        .get_account_proof(address, account)
        .map_err(|e| FoldError::PriorStateMembershipFailed(e.to_string()))?;
    let smt_proof_bytes =
        hex::decode(&proof.proof_hex).map_err(|e| FoldError::Serialization(e.to_string()))?;
    let balance_pulse: u128 = proof
        .balance_pulse
        .parse()
        .map_err(|e: std::num::ParseIntError| FoldError::Serialization(e.to_string()))?;
    Ok(AccountStateWitness {
        address: proof.address,
        balance_pulse,
        nonce: proof.nonce,
        exists: proof.exists,
        smt_proof_bytes,
    })
}
