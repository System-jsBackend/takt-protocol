use rayon::prelude::*;
use sparse_merkle_tree::{default_store::DefaultStore, SparseMerkleTree, H256};
use std::time::Instant;
use takt_core::{
    compute_block_reward_pulse, encode_transfer_binary, generate_keypair_from_seed,
    hash32_to_address, sign_message, AccountState, ChainState, ChannelState, ChannelStatus,
    SignedTransaction, TxPayload, BASE_TX_FEE_PULSE, MAINNET_CHAIN_ID, PULSE_PER_TAKT,
};
use takt_state_tree::{
    account_key, account_key_from_hash32, account_leaf_value, channel_key, channel_leaf_value,
    collect_block_touched_keys, compute_state_commitment_v2, decode_account_binary, decode_hex_32,
    encode_account_binary, verify_account_proof_against_smt_root,
    verify_account_proof_against_state_root_v2, AccountDelta, ChannelDelta, Sha3_256Hasher,
    StateTreeCheckpoint, TaktStateTree,
};

fn deterministic_hash32(i: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[0..8].copy_from_slice(&i.to_le_bytes());
    seed[24..32].copy_from_slice(&(!i).to_be_bytes());
    takt_core::sha3_256(&seed)
}

#[test]
fn test_100k_random_account_updates_and_benchmark() {
    const COUNT: usize = 100_000;
    let start_prep = Instant::now();
    let entries: Vec<(String, u128, u64)> = (1..=COUNT as u64)
        .into_par_iter()
        .map(|i| {
            let h32 = deterministic_hash32(i);
            let addr = hash32_to_address(&h32).unwrap();
            let bal = (i as u128).wrapping_mul(1_000_000_007) + 1;
            let nonce = i % 97;
            (addr, bal, nonce)
        })
        .collect();
    let prep_ms = start_prep.elapsed().as_millis();

    let start_leaves = Instant::now();
    let raw_leaves: Vec<(H256, H256)> = entries
        .par_iter()
        .map(|(addr, bal, nonce)| (account_key(addr).unwrap(), account_leaf_value(*bal, *nonce)))
        .collect();

    let mut tree = TaktStateTree::default();
    let smt_root = tree.apply_raw_leaves(raw_leaves).expect("100k SMT update");
    let smt_ms = start_leaves.elapsed().as_millis();

    println!(
        "[perf] 100,000 accounts: keygen={}ms, parallel_smt_100k={}ms, root={}",
        prep_ms,
        smt_ms,
        hex::encode(smt_root)
    );

    assert_ne!(smt_root, [0u8; 32]);

    // Verify membership proofs on multiple sampled indices across shards
    for idx in [0usize, 1, 42, 49_999, 99_999] {
        let (addr, bal, nonce) = &entries[idx];
        let acct = AccountState {
            balance_pulse: *bal,
            nonce: *nonce,
        };
        let proof = tree.get_account_proof(addr, Some(&acct)).unwrap();
        let proof_bytes = hex::decode(&proof.proof_hex).unwrap();
        assert!(verify_account_proof_against_smt_root(
            addr,
            *bal,
            *nonce,
            Some(true),
            &proof_bytes,
            &smt_root
        )
        .unwrap());
    }

    // Verify non-membership proof on an absent address
    let absent_addr = hash32_to_address(&deterministic_hash32(999_999)).unwrap();
    let non_proof = tree.get_account_proof(&absent_addr, None).unwrap();
    assert!(!non_proof.exists);
    let non_bytes = hex::decode(&non_proof.proof_hex).unwrap();
    assert!(verify_account_proof_against_smt_root(
        &absent_addr,
        0,
        0,
        Some(false),
        &non_bytes,
        &smt_root
    )
    .unwrap());
}

#[test]
fn test_parallel_equals_sequential_reference() {
    let mut seq = SparseMerkleTree::<Sha3_256Hasher, H256, DefaultStore<H256>>::default();
    let mut par = TaktStateTree::default();

    // Batch 1: 600 inserts (>= PARALLEL_BATCH_THRESHOLD = 128)
    let batch1: Vec<(H256, H256)> = (1..=600u64)
        .map(|i| {
            let h32 = deterministic_hash32(i);
            (
                account_key_from_hash32(&h32),
                account_leaf_value(i as u128 * 1000, i % 10),
            )
        })
        .collect();

    seq.update_all(batch1.clone()).unwrap();
    par.apply_raw_leaves(batch1).unwrap();
    assert_eq!(
        <[u8; 32]>::from(*seq.root()),
        par.smt_root(),
        "batch1 root must match sequential reference bit-for-bit"
    );

    // Batch 2: 200 mixed updates + zero deletions (>= 128)
    let batch2: Vec<(H256, H256)> = (1..=200u64)
        .map(|i| {
            let h32 = deterministic_hash32(i * 2);
            let val = if i % 3 == 0 {
                H256::zero() // delete
            } else {
                account_leaf_value(i as u128 * 9999, i + 5)
            };
            (account_key_from_hash32(&h32), val)
        })
        .collect();

    seq.update_all(batch2.clone()).unwrap();
    par.apply_raw_leaves(batch2).unwrap();
    assert_eq!(
        <[u8; 32]>::from(*seq.root()),
        par.smt_root(),
        "batch2 root after mixed updates/deletes must match sequential reference"
    );
}

#[test]
fn test_rejects_wrong_balance_and_wrong_nonce() {
    let kp = generate_keypair_from_seed([0x11u8; 32]).unwrap();
    let acct = AccountState {
        balance_pulse: 5_000_000_000_000,
        nonce: 7,
    };
    let mut tree = TaktStateTree::default();
    tree.apply_block_delta(
        1,
        "11".repeat(32),
        &[AccountDelta {
            address: &kp.address,
            previous: None,
            updated: Some(acct.clone()),
        }],
        &[],
        8_000_000_000_000,
        50_000_000,
    )
    .unwrap();

    let proof = tree.get_account_proof(&kp.address, Some(&acct)).unwrap();
    let proof_bytes = hex::decode(&proof.proof_hex).unwrap();
    let smt_root = decode_hex_32(&proof.smt_root_v2).unwrap();
    let commit_root = decode_hex_32(&proof.state_root_v2).unwrap();

    // Valid proof passes
    assert!(verify_account_proof_against_state_root_v2(
        &kp.address,
        acct.balance_pulse,
        acct.nonce,
        Some(true),
        &proof_bytes,
        &smt_root,
        8_000_000_000_000,
        50_000_000,
        &commit_root,
    )
    .unwrap());

    // Wrong balance rejected
    for bad_bal in [0u128, acct.balance_pulse - 1, acct.balance_pulse + 1] {
        assert!(!verify_account_proof_against_smt_root(
            &kp.address,
            bad_bal,
            acct.nonce,
            Some(true),
            &proof_bytes,
            &smt_root,
        )
        .unwrap());
    }

    // Wrong nonce rejected
    for bad_nonce in [0u64, 6, 8] {
        assert!(!verify_account_proof_against_smt_root(
            &kp.address,
            acct.balance_pulse,
            bad_nonce,
            Some(true),
            &proof_bytes,
            &smt_root,
        )
        .unwrap());
    }

    // Claiming non-membership for existing account rejected
    assert!(!verify_account_proof_against_smt_root(
        &kp.address,
        acct.balance_pulse,
        acct.nonce,
        Some(false),
        &proof_bytes,
        &smt_root,
    )
    .unwrap());

    // Tampered supply totals rejected
    assert!(!verify_account_proof_against_state_root_v2(
        &kp.address,
        acct.balance_pulse,
        acct.nonce,
        Some(true),
        &proof_bytes,
        &smt_root,
        8_000_000_000_001, // tampered minted
        50_000_000,
        &commit_root,
    )
    .unwrap());
}

#[test]
fn test_nonexistent_account_and_domain_separation() {
    let present = generate_keypair_from_seed([0x21u8; 32]).unwrap();
    let absent = generate_keypair_from_seed([0x22u8; 32]).unwrap();
    let acct = AccountState {
        balance_pulse: 1_000,
        nonce: 1,
    };

    // Binary encoding roundtrip
    let encoded = encode_account_binary(acct.balance_pulse, acct.nonce);
    assert_eq!(
        decode_account_binary(&encoded),
        (acct.balance_pulse, acct.nonce)
    );

    // Domain separation between account key and channel key even for identical bytes
    assert_ne!(
        account_key(&present.address).unwrap(),
        channel_key(&present.address)
    );

    let mut tree = TaktStateTree::default();
    let ch = ChannelState {
        channel_id: "aa".repeat(32),
        sender: present.address.clone(),
        recipient: absent.address.clone(),
        deposit_pulse: 500,
        root_hash_hex: "bb".repeat(32),
        max_steps: 10,
        unit_price_pulse: 50,
        expires_at: 9999999,
        status: ChannelStatus::OPEN,
        settled_amount_pulse: 0,
        steps_settled: 0,
        opened_height: 1,
    };
    tree.apply_block_delta(
        1,
        "cc".repeat(32),
        &[AccountDelta {
            address: &present.address,
            previous: None,
            updated: Some(acct),
        }],
        &[ChannelDelta {
            channel_id: &ch.channel_id,
            previous: None,
            updated: Some(ch.clone()),
        }],
        8_000_000_000_000,
        0,
    )
    .unwrap();

    // Absent account verification
    let proof = tree.get_account_proof(&absent.address, None).unwrap();
    assert!(!proof.exists);
    assert_eq!(proof.balance_pulse, "0");
    assert_eq!(proof.nonce, 0);

    let bytes = hex::decode(&proof.proof_hex).unwrap();
    let smt_root = decode_hex_32(&proof.smt_root_v2).unwrap();
    assert!(verify_account_proof_against_smt_root(
        &absent.address,
        0,
        0,
        Some(false),
        &bytes,
        &smt_root,
    )
    .unwrap());

    // Claiming an absent account has balance=1 or exists=true fails
    assert!(!verify_account_proof_against_smt_root(
        &absent.address,
        1,
        0,
        Some(true),
        &bytes,
        &smt_root,
    )
    .unwrap());
    assert!(!verify_account_proof_against_smt_root(
        &absent.address,
        0,
        0,
        Some(true),
        &bytes,
        &smt_root,
    )
    .unwrap());
    assert_ne!(channel_leaf_value(Some(&ch)).unwrap(), H256::zero());
}

fn build_signed_transfer(
    from: &takt_core::TaktKeypair,
    to: &str,
    nonce: u64,
    amount_pulse: u128,
) -> SignedTransaction {
    let preimage = encode_transfer_binary(
        MAINNET_CHAIN_ID,
        nonce,
        &from.address,
        to,
        amount_pulse,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&preimage, &from.secret_key).unwrap();
    SignedTransaction {
        chain_id: MAINNET_CHAIN_ID,
        nonce,
        payload: TxPayload::Transfer {
            sender: from.address.clone(),
            recipient: to.to_string(),
            amount_pulse: amount_pulse.to_string(),
            fee_pulse: BASE_TX_FEE_PULSE.to_string(),
        },
        public_key_hex: hex::encode(from.public_key),
        signature_hex: hex::encode(sig),
    }
}

fn mine_test_block(
    state: &ChainState,
    miner: &str,
    txs: Vec<SignedTransaction>,
    ts: u64,
) -> takt_core::Block {
    let (mut block, _) = state.build_candidate_block(miner, txs, ts).unwrap();
    let mut n = 0u64;
    loop {
        block.header.nonce = n;
        let p = block.header.pow_hash();
        if takt_core::hash_meets_difficulty(&p, block.header.difficulty) {
            block.pow_hash = hex::encode(p);
            block.hash = block.header.block_hash_hex();
            return block;
        }
        n = n.wrapping_add(1);
    }
}

fn step_state_and_tree(
    state: &mut ChainState,
    tree: &mut TaktStateTree,
    block: &takt_core::Block,
    ts: u64,
) {
    let (accts, chans) = collect_block_touched_keys(state, block);
    let prev_accts: Vec<_> = accts
        .iter()
        .map(|a| state.accounts.get(a).cloned())
        .collect();
    let prev_chans: Vec<_> = chans
        .iter()
        .map(|c| state.channels.get(c).cloned())
        .collect();
    state.apply_block_at(block, ts).unwrap();
    let ad: Vec<_> = accts
        .iter()
        .zip(prev_accts)
        .map(|(a, prev)| AccountDelta {
            address: a,
            previous: prev,
            updated: state.accounts.get(a).cloned(),
        })
        .collect();
    let cd: Vec<_> = chans
        .iter()
        .zip(prev_chans)
        .map(|(c, prev)| ChannelDelta {
            channel_id: c,
            previous: prev,
            updated: state.channels.get(c).cloned(),
        })
        .collect();
    tree.apply_block_delta(
        state.height,
        state.tip_hash.clone(),
        &ad,
        &cd,
        state.total_minted_pulse,
        state.total_burned_pulse,
    )
    .unwrap();
}

#[test]
fn test_incremental_vs_scratch_determinism_reorg_and_old_hashes_preserved() {
    let miner = generate_keypair_from_seed([0x31u8; 32]).unwrap();
    let bob = generate_keypair_from_seed([0x32u8; 32]).unwrap();
    let charlie = generate_keypair_from_seed([0x33u8; 32]).unwrap();
    let t0 = 1_765_584_000u64;

    let genesis = ChainState::genesis_block(MAINNET_CHAIN_ID, &miner.address, t0);
    let genesis_legacy_hash = genesis.hash.clone();
    let genesis_legacy_state_root = genesis.header.state_root.clone();

    let mut state_a = ChainState::new(MAINNET_CHAIN_ID);
    let mut tree_a = TaktStateTree::default();
    step_state_and_tree(&mut state_a, &mut tree_a, &genesis, t0);

    // Same block on Node B produces identical V2 root and legacy hashes remain invariant
    let mut state_b = ChainState::new(MAINNET_CHAIN_ID);
    let mut tree_b = TaktStateTree::default();
    step_state_and_tree(&mut state_b, &mut tree_b, &genesis, t0);
    assert_eq!(tree_a.state_root_v2(), tree_b.state_root_v2());
    assert_eq!(genesis.hash, genesis_legacy_hash);
    assert_eq!(state_a.compute_state_root(), genesis_legacy_state_root);

    // Block 1: miner -> bob
    let tx1 = build_signed_transfer(&miner, &bob.address, 0, 2 * PULSE_PER_TAKT);
    let b1 = mine_test_block(&state_a, &miner.address, vec![tx1], t0 + 20);
    step_state_and_tree(&mut state_a, &mut tree_a, &b1, t0 + 20);

    // Snapshot height 1 for reorg comparison
    let tree_at_h1_root = tree_a.state_root_v2();

    // Block 2 & 3 on old fork: bob -> charlie
    let tx2 = build_signed_transfer(&bob, &charlie.address, 0, PULSE_PER_TAKT);
    let b2 = mine_test_block(&state_a, &miner.address, vec![tx2], t0 + 40);
    step_state_and_tree(&mut state_a, &mut tree_a, &b2, t0 + 40);
    let b3 = mine_test_block(&state_a, &miner.address, vec![], t0 + 60);
    step_state_and_tree(&mut state_a, &mut tree_a, &b3, t0 + 60);

    // Incremental vs scratch rebuild check at height 3
    let rebuilt_h3 = TaktStateTree::from_chain_state(&state_a).unwrap();
    assert_eq!(tree_a.smt_root(), rebuilt_h3.smt_root());
    assert_eq!(tree_a.state_root_v2(), rebuilt_h3.state_root_v2());
    assert_eq!(
        rebuilt_h3.total_burned_pulse,
        BASE_TX_FEE_PULSE // (tx1 fee 50% burned + tx2 fee 50% burned)
    );
    assert_eq!(
        rebuilt_h3.total_minted_pulse,
        compute_block_reward_pulse(0)
            + compute_block_reward_pulse(1)
            + compute_block_reward_pulse(2)
            + compute_block_reward_pulse(3)
    );

    // Verify supply commitment formula matches exact spec
    let expected_commit = compute_state_commitment_v2(
        &rebuilt_h3.smt_root(),
        rebuilt_h3.total_minted_pulse,
        rebuilt_h3.total_burned_pulse,
    );
    assert_eq!(expected_commit, rebuilt_h3.state_root_v2());

    // Rollback to height 1 -> must match height 1 root cleanly
    assert!(tree_a.can_rollback_to(1));
    tree_a.rollback_to(1).unwrap();
    assert_eq!(tree_a.height, 1);
    assert_eq!(tree_a.state_root_v2(), tree_at_h1_root);

    // Startup verification passes on valid checkpoint, fails on tampered checkpoint
    let valid_cp = rebuilt_h3.checkpoint();
    assert!(
        TaktStateTree::load_and_verify_from_chain_state(&state_a, Some(&valid_cp), vec![]).is_ok()
    );

    let bad_cp = StateTreeCheckpoint {
        smt_root_v2: "ff".repeat(32),
        ..valid_cp
    };
    assert!(
        TaktStateTree::load_and_verify_from_chain_state(&state_a, Some(&bad_cp), vec![]).is_err()
    );
}
