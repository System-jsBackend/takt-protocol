#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use risc0_zkvm::guest::env;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use sparse_merkle_tree::{traits::Hasher, CompiledMerkleProof, H256};

risc0_zkvm::guest::entry!(main);

const FEE_BURN_BPS: u128 = 2_500;
const ML_DSA_65_PK_LEN: usize = 1_952;
const ML_DSA_65_SIG_LEN: usize = 3_309;

const TAG_PUBLIC_INPUTS_V1: &[u8] = b"TAKT_FOLD_PUBLIC_INPUTS_V1";
const TAG_TX_COMMITMENT_V1: &[u8] = b"TAKT_FOLD_TX_COMMITMENT_V1";
const TAG_TRANSFER_AUTH_V1: &[u8] = b"TAKT_FOLD_TRANSFER_AUTH_V1";
const TAG_FOLD_CHAIN_V1: &[u8] = b"TAKT_FOLD_CHAIN_V1";

const TAG_ACCOUNT_KEY: &[u8] = b"TAKT_SMT_V2:ACCT_KEY:";
const TAG_ACCOUNT_VAL: &[u8] = b"TAKT_SMT_V2:ACCT_VAL:";
const TAG_STATE_COMMITMENT_V2: &[u8] = b"TAKT_SMT_V2:STATE_COMMIT:";

#[derive(Clone, Default)]
struct GuestSha3Hasher(Sha3_256);

impl Hasher for GuestSha3Hasher {
    fn write_h256(&mut self, h: &H256) {
        self.0.update(h.as_slice());
    }

    fn write_byte(&mut self, b: u8) {
        self.0.update([b]);
    }

    fn finish(self) -> H256 {
        let out: [u8; 32] = self.0.finalize().into();
        H256::from(out)
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

fn sha3_256_tagged(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(tag);
    h.update(payload);
    h.finalize().into()
}

fn account_key_from_hash32(addr_hash32: &[u8; 32]) -> H256 {
    H256::from(sha3_256_tagged(TAG_ACCOUNT_KEY, addr_hash32))
}

fn account_leaf_value(balance_pulse: u128, nonce: u64) -> H256 {
    if balance_pulse == 0 && nonce == 0 {
        return H256::zero();
    }
    let mut encoded = [0u8; 24];
    encoded[0..16].copy_from_slice(&balance_pulse.to_be_bytes());
    encoded[16..24].copy_from_slice(&nonce.to_be_bytes());
    H256::from(sha3_256_tagged(TAG_ACCOUNT_VAL, &encoded))
}

fn compute_state_commitment_v2(
    smt_root: &[u8; 32],
    total_minted_pulse: u128,
    total_burned_pulse: u128,
) -> [u8; 32] {
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(smt_root);
    payload.extend_from_slice(&total_minted_pulse.to_be_bytes());
    payload.extend_from_slice(&total_burned_pulse.to_be_bytes());
    sha3_256_tagged(TAG_STATE_COMMITMENT_V2, &payload)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransitionPublicInputs {
    pub chain_id: u64,
    pub protocol_version: u32,
    pub previous_state_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub previous_block_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub block_height: u64,
    pub tx_commitment: [u8; 32],
    pub total_minted: u128,
    pub total_burned: u128,
    pub rules_hash: [u8; 32],
}

impl TransitionPublicInputs {
    fn public_inputs_hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(TAG_PUBLIC_INPUTS_V1);
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(self.protocol_version.to_be_bytes());
        hasher.update(self.previous_state_root);
        hasher.update(self.next_state_root);
        hasher.update(self.previous_block_hash);
        hasher.update(self.block_hash);
        hasher.update(self.block_height.to_be_bytes());
        hasher.update(self.tx_commitment);
        hasher.update(self.total_minted.to_be_bytes());
        hasher.update(self.total_burned.to_be_bytes());
        hasher.update(self.rules_hash);
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestAccountWitness {
    pub address_hash32: [u8; 32],
    pub balance_pulse: u128,
    pub nonce: u64,
    pub exists: bool,
    pub smt_proof_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestTransferTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub sender_hash32: [u8; 32],
    pub recipient_hash32: [u8; 32],
    pub amount_pulse: u128,
    pub fee_pulse: u128,
    pub tx_hash: [u8; 32],
    pub signing_preimage: Vec<u8>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestTransitionInput {
    pub public_inputs: TransitionPublicInputs,
    pub previous_smt_root: [u8; 32],
    pub next_smt_root: [u8; 32],
    pub prev_total_minted: u128,
    pub prev_total_burned: u128,
    pub block_reward_pulse: u128,
    pub coinbase_hash32: Option<[u8; 32]>,
    pub transactions: Vec<GuestTransferTx>,
    pub prior_accounts: Vec<GuestAccountWitness>,
    pub post_accounts: Vec<GuestAccountWitness>,
}

/// Guest input supporting single-step or multi-step consecutive block verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestBatchInput {
    pub prior_journal_chain_digest: Option<[u8; 32]>,
    pub prior_final_inputs: Option<TransitionPublicInputs>,
    pub steps: Vec<GuestTransitionInput>,
}

/// Public journal committed by the RISC Zero guest via `env::commit`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StateTransitionJournal {
    pub initial_public_inputs: TransitionPublicInputs,
    pub final_public_inputs: TransitionPublicInputs,
    pub public_inputs_digest: [u8; 32],
    pub prior_state_membership_verified: bool,
    pub transfer_auth_digest: [u8; 32],
    pub balance_and_nonce_verified: bool,
    pub supply_conservation_verified: bool,
    pub post_state_root_verified: bool,
    pub consecutive_chaining_verified: bool,
    pub step_count: u64,
    pub total_tx_count: u64,
    pub fold_chain_digest: [u8; 32],
}

fn verify_smt_account(
    witness: &GuestAccountWitness,
    smt_root: &[u8; 32],
    total_minted: u128,
    total_burned: u128,
    expected_state_root: &[u8; 32],
) {
    let expected_commit = compute_state_commitment_v2(smt_root, total_minted, total_burned);
    assert_eq!(
        &expected_commit, expected_state_root,
        "state_root_v2 commitment mismatch"
    );

    let derived_exists = witness.balance_pulse > 0 || witness.nonce > 0;
    assert_eq!(
        witness.exists, derived_exists,
        "account witness existence flag mismatch"
    );
    assert!(
        !witness.smt_proof_bytes.is_empty(),
        "SMT proof bytes must be non-empty"
    );

    let key = account_key_from_hash32(&witness.address_hash32);
    let leaf = account_leaf_value(witness.balance_pulse, witness.nonce);
    let root = H256::from(*smt_root);
    let compiled = CompiledMerkleProof(witness.smt_proof_bytes.clone());
    let valid = compiled
        .verify::<GuestSha3Hasher>(&root, vec![(key, leaf)])
        .expect("SMT proof decoding failed");
    assert!(valid, "SMT membership/non-membership verification failed");
}

fn verify_mldsa65_sig(signing_preimage: &[u8], signature: &[u8], public_key: &[u8]) {
    let pk_arr: [u8; ML_DSA_65_PK_LEN] = public_key
        .try_into()
        .expect("invalid ML-DSA-65 public key length");
    let sig_arr: [u8; ML_DSA_65_SIG_LEN] = signature
        .try_into()
        .expect("invalid ML-DSA-65 signature length");
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .expect("invalid ML-DSA-65 public key encoding");
    assert!(
        pk.verify(signing_preimage, &sig_arr, &[]),
        "ML-DSA-65 signature verification failed"
    );
}

fn verify_chaining(prev: &TransitionPublicInputs, next: &TransitionPublicInputs) {
    assert_eq!(prev.chain_id, next.chain_id, "chain_id discontinuity");
    assert_eq!(
        prev.protocol_version, next.protocol_version,
        "protocol_version discontinuity"
    );
    assert_eq!(prev.rules_hash, next.rules_hash, "rules_hash discontinuity");
    assert_eq!(
        prev.next_state_root, next.previous_state_root,
        "state root discontinuity"
    );
    assert_eq!(
        prev.block_hash, next.previous_block_hash,
        "block hash discontinuity"
    );
    assert_eq!(
        prev.block_height.checked_add(1),
        Some(next.block_height),
        "block height discontinuity"
    );
    assert!(
        next.total_minted >= prev.total_minted,
        "total_minted decreased"
    );
    assert!(
        next.total_burned >= prev.total_burned,
        "total_burned decreased"
    );
}

fn verify_single_step(input: &GuestTransitionInput) -> ([u8; 32], [u8; 32]) {
    let pub_in = &input.public_inputs;

    // 1. Verify prior state root commitment & prior SMT account witnesses.
    let expected_prev_root = compute_state_commitment_v2(
        &input.previous_smt_root,
        input.prev_total_minted,
        input.prev_total_burned,
    );
    assert_eq!(
        expected_prev_root, pub_in.previous_state_root,
        "previous_state_root mismatch"
    );

    let mut accounts: BTreeMap<[u8; 32], (u128, u64)> = BTreeMap::new();
    let mut sum_prior: u128 = 0;

    for w in &input.prior_accounts {
        assert!(
            !accounts.contains_key(&w.address_hash32),
            "duplicate prior account witness"
        );
        verify_smt_account(
            w,
            &input.previous_smt_root,
            input.prev_total_minted,
            input.prev_total_burned,
            &pub_in.previous_state_root,
        );
        sum_prior = sum_prior
            .checked_add(w.balance_pulse)
            .expect("prior sum overflow");
        accounts.insert(w.address_hash32, (w.balance_pulse, w.nonce));
    }

    // 2. Verify tx_commitment, transfer auth (ML-DSA-65), balance & nonce transitions.
    let mut tx_commit_hasher = Sha3_256::new();
    tx_commit_hasher.update(TAG_TX_COMMITMENT_V1);
    tx_commit_hasher.update((input.transactions.len() as u64).to_be_bytes());

    let mut auth_hasher = Sha3_256::new();
    auth_hasher.update(TAG_TRANSFER_AUTH_V1);
    auth_hasher.update(pub_in.chain_id.to_be_bytes());
    auth_hasher.update((input.transactions.len() as u64).to_be_bytes());

    let mut burned_delta: u128 = 0;
    let mut total_miner_fees: u128 = 0;

    for tx in &input.transactions {
        assert_eq!(tx.chain_id, pub_in.chain_id, "tx chain_id mismatch");
        tx_commit_hasher.update(tx.tx_hash);

        let derived_sender_hash32 = sha3_256(&tx.public_key);
        assert_eq!(
            derived_sender_hash32, tx.sender_hash32,
            "public key does not derive tx sender"
        );
        verify_mldsa65_sig(&tx.signing_preimage, &tx.signature, &tx.public_key);

        auth_hasher.update(tx.tx_hash);
        auth_hasher.update(derived_sender_hash32);

        let (sender_bal, sender_nonce) = accounts
            .get(&tx.sender_hash32)
            .copied()
            .expect("missing prior witness for sender");
        assert_eq!(sender_nonce, tx.nonce, "sender nonce mismatch");

        let total_debit = tx
            .amount_pulse
            .checked_add(tx.fee_pulse)
            .expect("amount + fee overflow");
        assert!(sender_bal >= total_debit, "insufficient sender balance");

        let new_sender_bal = sender_bal - total_debit;
        let new_sender_nonce = sender_nonce.checked_add(1).expect("nonce overflow");
        accounts.insert(tx.sender_hash32, (new_sender_bal, new_sender_nonce));

        let (recip_bal, recip_nonce) = accounts
            .get(&tx.recipient_hash32)
            .copied()
            .expect("missing prior witness for recipient");
        let new_recip_bal = recip_bal
            .checked_add(tx.amount_pulse)
            .expect("recipient balance overflow");
        accounts.insert(tx.recipient_hash32, (new_recip_bal, recip_nonce));

        let burned = tx
            .fee_pulse
            .checked_mul(FEE_BURN_BPS)
            .map(|v| v / 10_000)
            .expect("fee burn overflow");
        let miner_fee = tx.fee_pulse - burned;

        burned_delta = burned_delta.checked_add(burned).expect("burned overflow");
        total_miner_fees = total_miner_fees
            .checked_add(miner_fee)
            .expect("miner fee overflow");
    }

    let expected_tx_commitment: [u8; 32] = tx_commit_hasher.finalize().into();
    assert_eq!(
        expected_tx_commitment, pub_in.tx_commitment,
        "tx_commitment mismatch"
    );
    let step_auth_digest: [u8; 32] = auth_hasher.finalize().into();

    // 3. Coinbase reward + non-burned fee credit.
    let coinbase_credit = input
        .block_reward_pulse
        .checked_add(total_miner_fees)
        .expect("coinbase credit overflow");
    if coinbase_credit > 0 {
        let cb_hash32 = input
            .coinbase_hash32
            .expect("coinbase_hash32 required when coinbase_credit > 0");
        let (cb_bal, cb_nonce) = accounts
            .get(&cb_hash32)
            .copied()
            .expect("missing prior witness for coinbase");
        let new_cb_bal = cb_bal
            .checked_add(coinbase_credit)
            .expect("coinbase balance overflow");
        accounts.insert(cb_hash32, (new_cb_bal, cb_nonce));
    }

    // 4. Supply conservation checks.
    let expected_next_minted = input
        .prev_total_minted
        .checked_add(input.block_reward_pulse)
        .expect("total_minted overflow");
    let expected_next_burned = input
        .prev_total_burned
        .checked_add(burned_delta)
        .expect("total_burned overflow");
    assert_eq!(
        pub_in.total_minted, expected_next_minted,
        "total_minted mismatch"
    );
    assert_eq!(
        pub_in.total_burned, expected_next_burned,
        "total_burned mismatch"
    );

    let mut sum_post: u128 = 0;
    for (bal, _) in accounts.values() {
        sum_post = sum_post.checked_add(*bal).expect("post sum overflow");
    }
    let lhs = sum_prior
        .checked_add(input.block_reward_pulse)
        .expect("supply lhs overflow");
    let rhs = sum_post
        .checked_add(burned_delta)
        .expect("supply rhs overflow");
    assert_eq!(lhs, rhs, "supply conservation violated");

    // 5. Post state root & post SMT account proof verification.
    let expected_next_root =
        compute_state_commitment_v2(&input.next_smt_root, expected_next_minted, expected_next_burned);
    assert_eq!(
        expected_next_root, pub_in.next_state_root,
        "next_state_root mismatch"
    );
    assert_eq!(
        input.post_accounts.len(),
        accounts.len(),
        "post_accounts count mismatch"
    );

    let mut seen_post = BTreeSet::new();
    for post in &input.post_accounts {
        assert!(
            seen_post.insert(post.address_hash32),
            "duplicate post account witness"
        );
        let (expected_bal, expected_nonce) = accounts
            .get(&post.address_hash32)
            .copied()
            .expect("unexpected post account witness");
        assert_eq!(post.balance_pulse, expected_bal, "post balance mismatch");
        assert_eq!(post.nonce, expected_nonce, "post nonce mismatch");
        verify_smt_account(
            post,
            &input.next_smt_root,
            expected_next_minted,
            expected_next_burned,
            &pub_in.next_state_root,
        );
    }

    (pub_in.public_inputs_hash(), step_auth_digest)
}

pub fn main() {
    let batch: GuestBatchInput = env::read();
    assert!(
        !batch.steps.is_empty(),
        "at least one transition step is required"
    );

    if let Some(prev_inputs) = &batch.prior_final_inputs {
        verify_chaining(prev_inputs, &batch.steps[0].public_inputs);
    }

    let mut chain_hasher = Sha3_256::new();
    chain_hasher.update(TAG_FOLD_CHAIN_V1);
    if let Some(prior_digest) = batch.prior_journal_chain_digest {
        chain_hasher.update(prior_digest);
    }
    chain_hasher.update((batch.steps.len() as u64).to_be_bytes());

    let mut batch_auth_hasher = Sha3_256::new();
    batch_auth_hasher.update(TAG_TRANSFER_AUTH_V1);
    let mut total_tx_count: u64 = 0;

    for (idx, step) in batch.steps.iter().enumerate() {
        if idx > 0 {
            verify_chaining(&batch.steps[idx - 1].public_inputs, &step.public_inputs);
        }
        let (pub_digest, step_auth_digest) = verify_single_step(step);
        chain_hasher.update(pub_digest);
        batch_auth_hasher.update(step_auth_digest);
        total_tx_count = total_tx_count
            .checked_add(step.transactions.len() as u64)
            .expect("tx count overflow");
    }

    let initial_public_inputs = batch.steps.first().unwrap().public_inputs.clone();
    let final_public_inputs = batch.steps.last().unwrap().public_inputs.clone();

    let journal = StateTransitionJournal {
        public_inputs_digest: final_public_inputs.public_inputs_hash(),
        initial_public_inputs,
        final_public_inputs,
        prior_state_membership_verified: true,
        transfer_auth_digest: batch_auth_hasher.finalize().into(),
        balance_and_nonce_verified: true,
        supply_conservation_verified: true,
        post_state_root_verified: true,
        consecutive_chaining_verified: true,
        step_count: batch.steps.len() as u64,
        total_tx_count,
        fold_chain_digest: chain_hasher.finalize().into(),
    };

    env::commit(&journal);
}
