use std::collections::HashMap;
use std::time::Instant;

use takt_core::constants::{BASE_TX_FEE_PULSE, FEE_BURN_BPS, PULSE_PER_TAKT, TESTNET_CHAIN_ID};
use takt_core::core2::ProofVersion;
use takt_core::crypto::{generate_keypair_from_seed, sign_message, TaktKeypair};
use takt_core::wire::{SignedTransaction, TxPayload};
use takt_core::AccountState;
use takt_fold::{
    account_witness_from_tree, compute_tx_commitment, AccountStateWitness,
    DeterministicTransitionBackend, FoldError, ProofBackend, ProofVerifier, Risc0AdapterConfig,
    Risc0ExperimentalAdapter, StateTransitionInput, StateTransitionProof, TransitionPublicInputs,
};
use takt_state_tree::{AccountDelta, TaktStateTree};

fn deterministic_hash(tag: &[u8], n: u64) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(tag);
    h.update(n.to_be_bytes());
    h.finalize().into()
}

struct TestChain {
    chain_id: u64,
    protocol_version: u32,
    rules_hash: [u8; 32],
    tree: TaktStateTree,
    accounts: HashMap<String, AccountState>,
    height: u64,
    block_hash: [u8; 32],
    coinbase: TaktKeypair,
    senders: Vec<TaktKeypair>,
    recipients: Vec<TaktKeypair>,
}

impl TestChain {
    fn new(tx_capacity: usize) -> Self {
        let coinbase = generate_keypair_from_seed(deterministic_hash(b"coinbase", 0)).unwrap();
        let mut senders = Vec::with_capacity(tx_capacity);
        let mut recipients = Vec::with_capacity(tx_capacity);
        let mut accounts = HashMap::new();

        accounts.insert(
            coinbase.address.clone(),
            AccountState {
                balance_pulse: 0,
                nonce: 0,
            },
        );

        let initial_sender_bal = 100 * PULSE_PER_TAKT;
        let mut total_minted = 0u128;

        for i in 0..tx_capacity {
            let s = generate_keypair_from_seed(deterministic_hash(b"sender", i as u64)).unwrap();
            let r = generate_keypair_from_seed(deterministic_hash(b"recipient", i as u64)).unwrap();
            accounts.insert(
                s.address.clone(),
                AccountState {
                    balance_pulse: initial_sender_bal,
                    nonce: 0,
                },
            );
            total_minted += initial_sender_bal;
            senders.push(s);
            recipients.push(r);
        }

        let mut tree = TaktStateTree::new(0, hex::encode([0u8; 32]), total_minted, 0);
        let deltas: Vec<AccountDelta<'_>> = senders
            .iter()
            .map(|s| AccountDelta {
                address: &s.address,
                previous: None,
                updated: accounts.get(&s.address).cloned(),
            })
            .collect();
        tree.apply_block_delta(0, hex::encode([0u8; 32]), &deltas, &[], total_minted, 0)
            .unwrap();

        Self {
            chain_id: TESTNET_CHAIN_ID,
            protocol_version: 2,
            rules_hash: deterministic_hash(b"rules", 1),
            tree,
            accounts,
            height: 0,
            block_hash: deterministic_hash(b"genesis", 0),
            coinbase,
            senders,
            recipients,
        }
    }

    fn build_transition(
        &mut self,
        tx_count: usize,
        block_reward_pulse: u128,
    ) -> StateTransitionInput {
        assert!(tx_count <= self.senders.len());
        let prev_smt_root = self.tree.smt_root();
        let prev_state_root = self.tree.state_root_v2();
        let prev_total_minted = self.tree.total_minted_pulse;
        let prev_total_burned = self.tree.total_burned_pulse;
        let prev_block_hash = self.block_hash;
        let next_height = self.height + 1;
        let next_block_hash = deterministic_hash(b"block", next_height);

        let mut touched_addrs: Vec<String> = Vec::with_capacity(tx_count * 2 + 1);
        touched_addrs.push(self.coinbase.address.clone());
        for i in 0..tx_count {
            touched_addrs.push(self.senders[i].address.clone());
            touched_addrs.push(self.recipients[i].address.clone());
        }
        touched_addrs.sort();
        touched_addrs.dedup();

        let prior_accounts: Vec<AccountStateWitness> = touched_addrs
            .iter()
            .map(|addr| {
                account_witness_from_tree(&self.tree, addr, self.accounts.get(addr)).unwrap()
            })
            .collect();

        let prev_snapshot = self.accounts.clone();
        let mut txs = Vec::with_capacity(tx_count);
        let mut burned_delta = 0u128;
        let mut miner_fees = 0u128;
        let send_amount = PULSE_PER_TAKT / 10;
        let fee = BASE_TX_FEE_PULSE;

        for i in 0..tx_count {
            let sender = &self.senders[i];
            let recip = &self.recipients[i];
            let s_state = self.accounts.get_mut(&sender.address).unwrap();
            let nonce = s_state.nonce;
            s_state.balance_pulse -= send_amount + fee;
            s_state.nonce += 1;

            let r_state = self
                .accounts
                .entry(recip.address.clone())
                .or_insert(AccountState {
                    balance_pulse: 0,
                    nonce: 0,
                });
            r_state.balance_pulse += send_amount;

            let burned = fee * FEE_BURN_BPS / 10_000;
            burned_delta += burned;
            miner_fees += fee - burned;

            let mut tx = SignedTransaction {
                chain_id: self.chain_id,
                nonce,
                payload: TxPayload::Transfer {
                    sender: sender.address.clone(),
                    recipient: recip.address.clone(),
                    amount_pulse: send_amount.to_string(),
                    fee_pulse: fee.to_string(),
                },
                public_key_hex: hex::encode(sender.public_key),
                signature_hex: String::new(),
            };
            let preimage = tx.signing_preimage().unwrap();
            let sig = sign_message(&preimage, &sender.secret_key).unwrap();
            tx.signature_hex = hex::encode(sig);
            txs.push(tx);
        }

        if block_reward_pulse + miner_fees > 0 {
            let cb = self
                .accounts
                .entry(self.coinbase.address.clone())
                .or_insert(AccountState {
                    balance_pulse: 0,
                    nonce: 0,
                });
            cb.balance_pulse += block_reward_pulse + miner_fees;
        }

        let next_total_minted = prev_total_minted + block_reward_pulse;
        let next_total_burned = prev_total_burned + burned_delta;

        let deltas: Vec<AccountDelta<'_>> = touched_addrs
            .iter()
            .map(|addr| AccountDelta {
                address: addr,
                previous: prev_snapshot.get(addr).cloned(),
                updated: self.accounts.get(addr).cloned(),
            })
            .collect();

        self.tree
            .apply_block_delta(
                next_height,
                hex::encode(next_block_hash),
                &deltas,
                &[],
                next_total_minted,
                next_total_burned,
            )
            .unwrap();

        self.height = next_height;
        self.block_hash = next_block_hash;

        let next_smt_root = self.tree.smt_root();
        let next_state_root = self.tree.state_root_v2();
        let tx_commitment = compute_tx_commitment(&txs).unwrap();

        let post_accounts: Vec<AccountStateWitness> = touched_addrs
            .iter()
            .map(|addr| {
                account_witness_from_tree(&self.tree, addr, self.accounts.get(addr)).unwrap()
            })
            .collect();

        StateTransitionInput {
            public_inputs: TransitionPublicInputs {
                chain_id: self.chain_id,
                protocol_version: self.protocol_version,
                previous_state_root: prev_state_root,
                next_state_root,
                previous_block_hash: prev_block_hash,
                block_hash: next_block_hash,
                block_height: next_height,
                tx_commitment,
                total_minted: next_total_minted,
                total_burned: next_total_burned,
                rules_hash: self.rules_hash,
            },
            previous_smt_root: prev_smt_root,
            next_smt_root,
            prev_total_minted,
            prev_total_burned,
            block_reward_pulse,
            coinbase_address: Some(self.coinbase.address.clone()),
            transactions: txs,
            prior_accounts,
            post_accounts,
        }
    }
}

#[test]
fn deterministic_transition_and_benchmarks_1_10_100() {
    let backend = DeterministicTransitionBackend::new();
    const {
        assert!(!DeterministicTransitionBackend::IS_CRYPTOGRAPHIC_ZK_STARK);
        assert!(!DeterministicTransitionBackend::IS_RECURSIVE_STARK);
    }

    println!("\n=== TAKT-FOLD BENCHMARK (DeterministicTransitionBackend) ===");
    println!(
        "{:<8} | {:<14} | {:<14} | {:<14} | {:<16} | {:<15}",
        "Txs",
        "Gen Time (ms)",
        "Ver Time (ms)",
        "Proof (bytes)",
        "Footprint (KB)",
        "Recursive Depth"
    );

    for tx_count in [1usize, 10, 100] {
        let mut chain = TestChain::new(tx_count);
        let input = chain.build_transition(tx_count, 8 * PULSE_PER_TAKT);

        let t0 = Instant::now();
        let proof = backend.prove_transition(&input).expect("prove_transition");
        let gen_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let output = backend
            .verify_transition(&proof)
            .expect("verify_transition");
        let ver_ms = t1.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(output.tx_count, tx_count);
        assert!(output.supply_conserved);
        assert!(!proof.is_cryptographic_zk_stark);
        assert!(!proof.is_recursive_stark);

        let bundle = backend
            .fold_proofs(std::slice::from_ref(&proof))
            .expect("fold 1");
        assert_eq!(bundle.depth, 1);

        let envelope_bytes = serde_json::to_vec(&proof).unwrap().len();
        let input_bytes = serde_json::to_vec(&input).unwrap().len();
        let footprint_kb = (envelope_bytes + input_bytes) as f64 / 1024.0;

        println!(
            "{:<8} | {:<14.3} | {:<14.3} | {:<14} | {:<16.2} | {:<15}",
            tx_count,
            gen_ms,
            ver_ms,
            proof.proof_bytes.len(),
            footprint_kb,
            bundle.depth
        );
    }
}

#[test]
fn chained_folding_and_tamper_rejections() {
    let backend = DeterministicTransitionBackend::new();
    let mut chain = TestChain::new(5);

    let in1 = chain.build_transition(2, 8 * PULSE_PER_TAKT);
    let in2 = chain.build_transition(2, 8 * PULSE_PER_TAKT);
    let in3 = chain.build_transition(1, 8 * PULSE_PER_TAKT);

    let p1 = backend.prove_transition(&in1).unwrap();
    let p2 = backend.prove_transition(&in2).unwrap();
    let p3 = backend.prove_transition(&in3).unwrap();

    let bundle = backend
        .fold_proofs(&[p1.clone(), p2.clone(), p3.clone()])
        .unwrap();
    assert_eq!(bundle.depth, 3);
    assert!(!bundle.is_recursive_stark);
    let final_pub = backend.verify_bundle(&bundle).unwrap();
    assert_eq!(final_pub, in3.public_inputs);

    // 1. Reject tampered next_state_root
    let mut bad_root_proof = p1.clone();
    bad_root_proof.output.public_inputs.next_state_root[0] ^= 0xFF;
    assert!(matches!(
        backend.verify_transition(&bad_root_proof),
        Err(FoldError::PublicInputsMismatch(_))
    ));

    let mut bad_root_input = in1.clone();
    bad_root_input.public_inputs.next_state_root[0] ^= 0xFF;
    assert!(matches!(
        backend.prove_transition(&bad_root_input),
        Err(FoldError::StateRootMismatch { .. })
    ));

    // 2. Reject wrong chain_id
    let mut bad_chain_input = in1.clone();
    bad_chain_input.public_inputs.chain_id = 999_999;
    assert!(matches!(
        backend.prove_transition(&bad_chain_input),
        Err(FoldError::PublicInputsMismatch(_))
    ));

    // 3. Reject supply mismatch
    let mut bad_supply_input = in1.clone();
    bad_supply_input.public_inputs.total_minted += 1;
    assert!(matches!(
        backend.prove_transition(&bad_supply_input),
        Err(FoldError::SupplyConservationViolated(_))
    ));

    // 4. Reject non-consecutive folding (skipping block 2)
    assert!(matches!(
        backend.fold_proofs(&[p1, p3]),
        Err(FoldError::ChainingFailed(_))
    ));
}

#[test]
fn risc0_adapter_rejects_dev_mode_in_production_and_reports_missing_toolchain() {
    let adapter = Risc0ExperimentalAdapter::new(Risc0AdapterConfig::production_default());
    assert!(adapter.config.production_mode);
    assert!(!adapter.config.allow_dev_mode);
    assert!(!adapter.config.production_enabled);

    let mut chain = TestChain::new(1);
    let input = chain.build_transition(1, 0);
    let det_proof = DeterministicTransitionBackend::new()
        .prove_transition(&input)
        .unwrap();

    // Simulate a RISC0_DEV_MODE proof submitted to a production verifier.
    let dev_mode_proof = StateTransitionProof {
        version: ProofVersion::Risc0PrototypeV1,
        vk_id: adapter.verification_key_id(),
        backend_name: Risc0ExperimentalAdapter::BACKEND_NAME.to_string(),
        is_cryptographic_zk_stark: true,
        is_recursive_stark: true,
        dev_mode: true,
        output: det_proof.output.clone(),
        proof_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };

    let err = adapter.verify_transition(&dev_mode_proof).unwrap_err();
    assert!(
        matches!(err, FoldError::DevModeRejectedInProduction),
        "expected DevModeRejectedInProduction, got {err:?}"
    );

    // Non-dev-mode proof/prove call cleanly reports MissingToolchain.
    let prod_proof = StateTransitionProof {
        dev_mode: false,
        ..dev_mode_proof
    };
    let err2 = adapter.verify_transition(&prod_proof).unwrap_err();
    assert!(
        matches!(err2, FoldError::MissingToolchain(_)),
        "expected MissingToolchain, got {err2:?}"
    );

    let err3 = adapter.prove_transition(&input).unwrap_err();
    assert!(
        matches!(err3, FoldError::MissingToolchain(_)),
        "expected MissingToolchain, got {err3:?}"
    );
}
