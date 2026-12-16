use std::mem::size_of;
use std::time::Instant;
use takt_core::constants::{
    DIFFICULTY_DECAY_ACTIVATION_TS, DIFFICULTY_DECAY_GRACE_SEC, DIFFICULTY_DECAY_STEP_SEC,
    MAX_FUTURE_BLOCK_DRIFT_SEC, TESTNET_CHAIN_ID,
};
use takt_core::core2::{
    ExperimentalStateRootV2, HeaderTrustAnchor, StateProofVerifier, TrustedRootSource,
};
use takt_core::crypto::{generate_keypair_from_seed, sha3_256, sign_message};
use takt_core::pow::{effective_difficulty, hash_meets_difficulty};
use takt_core::state::{AccountState, Block, BlockHeader, ChainState};
use takt_core::wire::{SignedTransaction, TxPayload};
use takt_light::{
    compute_tx_root_from_ids, CheckpointStore, CompactBlock, HeaderChain, HeaderNode,
    LightClientError, LightVerifier,
};
use takt_state_tree::{AccountDelta, TaktStateTree};

fn test_miner_address(seed_byte: u8) -> String {
    generate_keypair_from_seed([seed_byte; 32])
        .expect("deterministic keypair")
        .address
}

fn mine_header(mut header: BlockHeader) -> BlockHeader {
    for nonce in 0..u64::MAX {
        header.nonce = nonce;
        let pow = header.pow_hash();
        if hash_meets_difficulty(&pow, header.difficulty) {
            return header;
        }
    }
    unreachable!("failed to mine test header")
}

fn empty_tx_root() -> String {
    hex::encode(sha3_256(b"TAKT_EMPTY_TXS"))
}

fn make_header(
    height: u64,
    prev_hash: String,
    timestamp: u64,
    difficulty: u64,
    miner_address: String,
) -> BlockHeader {
    mine_header(BlockHeader {
        height,
        chain_id: TESTNET_CHAIN_ID,
        prev_hash,
        tx_root: empty_tx_root(),
        state_root: hex::encode([0x11u8; 32]),
        timestamp,
        difficulty,
        nonce: 0,
        miner_address,
        reward_pulse: "8000000000000".to_string(),
        burned_pulse: "0".to_string(),
    })
}

#[test]
fn test_merkle_proof_membership_non_membership_and_untrusted_rpc_rejection() {
    let alice = test_miner_address(1);
    let bob = test_miner_address(2);
    let tip_hash = [0xABu8; 32];
    let tip_hash_hex = hex::encode(tip_hash);

    let mut tree = TaktStateTree::new(10, tip_hash_hex.clone(), 8_000_000_000_000, 0);
    let alice_state = AccountState {
        balance_pulse: 5_000_000_000_000,
        nonce: 3,
    };
    tree.apply_block_delta(
        10,
        tip_hash_hex.clone(),
        &[AccountDelta {
            address: &alice,
            previous: None,
            updated: Some(alice_state.clone()),
        }],
        &[],
        8_000_000_000_000,
        0,
    )
    .expect("apply delta");
    let membership_proof = tree
        .get_account_proof(&alice, Some(&alice_state))
        .expect("membership proof");
    let non_membership_proof = tree
        .get_account_proof(&bob, None)
        .expect("non-membership proof");

    let mut checkpoints = CheckpointStore::new();
    let trusted_anchor = checkpoints.insert_checkpoint(
        10,
        tip_hash,
        tree.smt_root(),
        tree.state_root_v2(),
        8_000_000_000_000,
        0,
    );

    let strict_verifier = LightVerifier::new();

    // 1. Membership proof against CheckpointStore
    let verdict_m = strict_verifier
        .verify_account_proof_from_store(&membership_proof, &checkpoints)
        .expect("verify membership");
    assert!(verdict_m.valid);
    assert!(verdict_m.trusted_root_used);
    assert!(verdict_m.experimental);

    // 2. Non-membership proof against CheckpointStore
    let verdict_nm = strict_verifier
        .verify_account_proof_from_store(&non_membership_proof, &checkpoints)
        .expect("verify non-membership");
    assert!(verdict_nm.valid);
    assert!(verdict_nm.trusted_root_used);
    assert!(verdict_nm.experimental);

    // 3. Tampered balance fails verification
    let mut tampered = membership_proof.clone();
    tampered.balance_pulse = "9999999999999".to_string();
    let verdict_tampered = strict_verifier
        .verify_account_proof_with_anchor(&tampered, &trusted_anchor)
        .expect("tampered verdict");
    assert!(!verdict_tampered.valid);
    assert!(verdict_tampered.experimental);

    // 4. UntrustedRpc is rejected by default
    let mut untrusted_anchor = trusted_anchor.clone();
    untrusted_anchor.source = TrustedRootSource::UntrustedRpc;

    let err = strict_verifier
        .verify_account_proof_with_anchor(&membership_proof, &untrusted_anchor)
        .expect_err("UntrustedRpc must be rejected");
    assert!(matches!(err, LightClientError::UntrustedRootSource));
    assert!(matches!(
        checkpoints.insert_trusted(untrusted_anchor.clone()),
        Err(LightClientError::UntrustedRootSource)
    ));

    // 5. Explicit unsafe override allows UntrustedRpc with trusted_root_used=false
    let unsafe_verifier = LightVerifier::new_unsafe_allow_untrusted();
    let verdict_unsafe = unsafe_verifier
        .verify_account_proof_with_anchor(&membership_proof, &untrusted_anchor)
        .expect("unsafe override");
    assert!(verdict_unsafe.valid);
    assert!(!verdict_unsafe.trusted_root_used);
    assert!(verdict_unsafe.experimental);
    assert!(verdict_unsafe
        .warnings
        .iter()
        .any(|w| w.contains("UNSAFE OVERRIDE")));

    // 6. StateProofVerifier trait implementation
    let raw_proof_bytes = hex::decode(&membership_proof.proof_hex).unwrap();
    let trait_verdict = StateProofVerifier::verify_account_proof(
        &strict_verifier,
        &alice,
        5_000_000_000_000,
        3,
        &raw_proof_bytes,
        &trusted_anchor,
    )
    .expect("trait verify");
    assert!(trait_verdict.valid);
    assert!(trait_verdict.trusted_root_used);
    assert!(trait_verdict.experimental);
}

#[test]
fn test_header_verification_linkage_pow_difficulty_and_timestamps() {
    let miner = test_miner_address(7);
    let t0 = DIFFICULTY_DECAY_ACTIVATION_TS - 1_000;
    let genesis = make_header(0, "0".repeat(64), t0, 16, miner.clone());
    let mut chain = HeaderChain::from_genesis(genesis.clone()).expect("genesis");

    let mut prev = genesis;
    let mut ts = t0 + 20;
    for h in 1..=5u64 {
        let next_diff = chain.best_tip().next_difficulty;
        let prev_ts = chain
            .best_tip()
            .recent_timestamps
            .last()
            .copied()
            .unwrap_or(0);
        let exp_diff = effective_difficulty(next_diff, prev_ts, ts);
        let hdr = make_header(h, prev.block_hash_hex(), ts, exp_diff, miner.clone());
        let outcome = chain
            .verify_and_insert_header(hdr.clone(), ts + 10)
            .expect("valid header");
        assert!(outcome.became_best_tip);
        assert!(!outcome.reorged);
        prev = hdr;
        ts += 20;
    }

    // Wrong chain_id rejected
    let mut bad_chain = make_header(6, prev.block_hash_hex(), ts, 16, miner.clone());
    bad_chain.chain_id = 99999;
    assert!(matches!(
        chain.verify_and_insert_header(bad_chain, ts + 10),
        Err(LightClientError::WrongChainId { .. })
    ));

    // Unknown parent rejected
    let orphan = make_header(6, "ff".repeat(32), ts, 16, miner.clone());
    assert!(matches!(
        chain.verify_and_insert_header(orphan, ts + 10),
        Err(LightClientError::UnknownParent(_))
    ));

    // Backwards timestamp rejected
    let backwards = make_header(6, prev.block_hash_hex(), ts - 25, 16, miner.clone());
    assert!(matches!(
        chain.verify_and_insert_header(backwards, ts + 10),
        Err(LightClientError::TimestampBackwards { .. })
    ));

    // Future drift rejected
    let too_far = make_header(
        6,
        prev.block_hash_hex(),
        ts + MAX_FUTURE_BLOCK_DRIFT_SEC + 100,
        16,
        miner.clone(),
    );
    assert!(matches!(
        chain.verify_and_insert_header(too_far, ts),
        Err(LightClientError::TimestampTooFarInFuture { .. })
    ));

    // Bad PoW rejected
    let mut bad_pow = make_header(6, prev.block_hash_hex(), ts, 16, miner.clone());
    for n in 0..10_000u64 {
        bad_pow.nonce = n;
        if !hash_meets_difficulty(&bad_pow.pow_hash(), bad_pow.difficulty) {
            break;
        }
    }
    assert!(matches!(
        chain.verify_and_insert_header(bad_pow, ts + 10),
        Err(LightClientError::PowTargetNotMet { .. })
    ));

    // Wrong difficulty rejected
    let bad_diff = make_header(6, prev.block_hash_hex(), ts, 999, miner.clone());
    assert!(matches!(
        chain.verify_and_insert_header(bad_diff, ts + 10),
        Err(LightClientError::InvalidDifficulty { .. })
    ));
}

#[test]
fn test_cumulative_work_heaviest_chain_wins_over_height_and_reorgs() {
    let miner = test_miner_address(9);
    let t_anchor = DIFFICULTY_DECAY_ACTIVATION_TS + 100;

    // Anchor at height 10 with difficulty 64 and steady 20s timestamps so next_difficulty = 64.
    let anchor = make_header(10, "aa".repeat(32), t_anchor, 64, miner.clone());
    let recent_ts = vec![t_anchor - 20, t_anchor];
    let anchor_work = 640u128;

    let mut chain = HeaderChain::from_checkpoint(anchor.clone(), recent_ts, anchor_work, None)
        .expect("checkpoint");
    assert_eq!(chain.best_tip().next_difficulty, 64);

    // Fork A: delayed past grace + 2 steps => difficulty decays 64 -> 16.
    // Two blocks on Fork A reach height 12, cumulative_work = 640 + 16 + 16 = 672.
    let t_a1 = t_anchor + DIFFICULTY_DECAY_GRACE_SEC + 2 * DIFFICULTY_DECAY_STEP_SEC;
    let diff_a1 = effective_difficulty(64, t_anchor, t_a1);
    assert_eq!(diff_a1, 16);
    let a1 = make_header(11, anchor.block_hash_hex(), t_a1, diff_a1, miner.clone());
    let out_a1 = chain
        .verify_and_insert_header(a1.clone(), t_a1 + 10)
        .expect("a1");
    assert!(out_a1.became_best_tip);
    assert!(!out_a1.reorged);

    let t_a2 = t_a1 + 20;
    let diff_a2 = effective_difficulty(chain.best_tip().next_difficulty, t_a1, t_a2);
    let a2 = make_header(12, a1.block_hash_hex(), t_a2, diff_a2, miner.clone());
    let out_a2 = chain
        .verify_and_insert_header(a2.clone(), t_a2 + 10)
        .expect("a2");
    assert!(out_a2.became_best_tip);
    assert_eq!(chain.best_tip().header.height, 12);
    let fork_a_work = 640u128 + (diff_a1 as u128) + (diff_a2 as u128);
    assert_eq!(chain.best_tip().cumulative_work, fork_a_work);

    // Fork B: 1 block within grace window => difficulty stays 64!
    // Height 11 < 12, BUT cumulative_work = 640 + 64 = 704 > 672 -> MUST REORG!
    let t_b1 = t_anchor + 20;
    let diff_b1 = effective_difficulty(64, t_anchor, t_b1);
    assert_eq!(diff_b1, 64);
    let b1 = make_header(11, anchor.block_hash_hex(), t_b1, diff_b1, miner.clone());
    let out_b1 = chain
        .verify_and_insert_header(b1.clone(), t_a2 + 10)
        .expect("b1");

    assert!(out_b1.became_best_tip);
    assert!(out_b1.reorged);
    assert_eq!(out_b1.previous_tip_hash, a2.block_hash_hex());
    assert_eq!(out_b1.new_tip_hash, b1.block_hash_hex());
    assert_eq!(chain.best_tip().header.height, 11);
    assert_eq!(chain.best_tip().cumulative_work, 704);
    assert!(chain.is_canonical(&b1.block_hash_hex()));
    assert!(!chain.is_canonical(&a2.block_hash_hex()));

    // Anchor V2 root on canonical Fork B and resolve via HeaderTrustAnchor
    let v2_root = ExperimentalStateRootV2 {
        experimental: true,
        height: 11,
        block_hash: b1.block_hash(),
        smt_root_v2: [0x33u8; 32],
        state_root_v2: [0x44u8; 32],
        total_minted_pulse: 1_000_000,
        total_burned_pulse: 0,
        source: TrustedRootSource::Checkpoint {
            height: 11,
            block_hash_hex: b1.block_hash_hex(),
        },
    };
    chain
        .attach_v2_root(&b1.block_hash_hex(), v2_root)
        .expect("attach v2 root");
    let resolved = chain
        .trusted_state_root_v2(11, &b1.block_hash())
        .expect("resolved from HeaderChain");
    assert!(resolved.experimental);
    assert!(matches!(
        resolved.source,
        TrustedRootSource::VerifiedHeaderChain { tip_height: 11, .. }
    ));
}

#[test]
fn test_compact_block_tx_root_and_bandwidth_efficiency() {
    let kp_sender = generate_keypair_from_seed([11u8; 32]).unwrap();
    let kp_recip = generate_keypair_from_seed([12u8; 32]).unwrap();

    let payload = TxPayload::Transfer {
        sender: kp_sender.address.clone(),
        recipient: kp_recip.address.clone(),
        amount_pulse: "1000000000000".to_string(),
        fee_pulse: "100000000".to_string(),
    };
    let sign_bytes = b"mock-sign-payload";
    let sig = sign_message(sign_bytes, &kp_sender.secret_key).expect("ml-dsa-65 sign");
    let tx = SignedTransaction {
        chain_id: TESTNET_CHAIN_ID,
        nonce: 1,
        payload,
        public_key_hex: hex::encode(kp_sender.public_key),
        signature_hex: hex::encode(sig),
    };

    let txs = vec![tx.clone(), tx];
    let tx_root = ChainState::compute_tx_root(&txs).expect("tx_root");
    let header = mine_header(BlockHeader {
        height: 1,
        chain_id: TESTNET_CHAIN_ID,
        prev_hash: "0".repeat(64),
        tx_root: tx_root.clone(),
        state_root: hex::encode([0x22u8; 32]),
        timestamp: DIFFICULTY_DECAY_ACTIVATION_TS,
        difficulty: 16,
        nonce: 0,
        miner_address: kp_sender.address.clone(),
        reward_pulse: "8000000000000".to_string(),
        burned_pulse: "0".to_string(),
    });

    let full_block = Block {
        hash: header.block_hash_hex(),
        pow_hash: hex::encode(header.pow_hash()),
        header,
        txs,
    };

    let compact = CompactBlock::from_block(&full_block, None).expect("compact block");
    compact.verify().expect("compact verify");

    let compact_ids_only =
        CompactBlock::from_block_ids_only(&full_block, None).expect("compact ids only");
    compact_ids_only.verify().expect("compact ids only verify");

    let full_json_len = serde_json::to_vec(&full_block).unwrap().len();
    let compact_len = compact.serialized_size_bytes().unwrap();
    let compact_ids_len = compact_ids_only.serialized_size_bytes().unwrap();
    assert!(compact_len < full_json_len / 4);
    assert!(compact_ids_len < compact_len);

    // Deterministic tx_root check catches tampering
    let mut bad_compact = compact.clone();
    bad_compact.tx_ids[0][0] ^= 0xFF;
    assert!(matches!(
        bad_compact.verify(),
        Err(LightClientError::InvalidCompactBlock(_))
    ));
    assert_eq!(compute_tx_root_from_ids(&compact.tx_ids), tx_root);
}

#[test]
fn test_light_client_measurements() {
    let alice = test_miner_address(21);
    let tip_hash = [0x55u8; 32];
    let tip_hash_hex = hex::encode(tip_hash);

    let mut tree = TaktStateTree::new(100, tip_hash_hex.clone(), 80_000_000_000_000, 0);
    let addrs_and_states: Vec<(String, AccountState)> = (0..64u8)
        .map(|i| {
            (
                test_miner_address(30 + i),
                AccountState {
                    balance_pulse: 1_000_000_000_000 + (i as u128),
                    nonce: i as u64,
                },
            )
        })
        .collect();
    let deltas: Vec<AccountDelta<'_>> = addrs_and_states
        .iter()
        .map(|(addr, st)| AccountDelta {
            address: addr.as_str(),
            previous: None,
            updated: Some(st.clone()),
        })
        .collect();
    tree.apply_block_delta(100, tip_hash_hex, &deltas, &[], 80_000_000_000_000, 0)
        .expect("apply 64 deltas");

    let target_addr = &addrs_and_states[0].0;
    let target_state = &addrs_and_states[0].1;
    let proof = tree
        .get_account_proof(target_addr, Some(target_state))
        .expect("proof");

    let raw_proof_bytes = hex::decode(&proof.proof_hex).unwrap().len();
    let json_proof_bytes = serde_json::to_vec(&proof).unwrap().len();

    let mut checkpoints = CheckpointStore::new();
    let anchor = checkpoints.insert_checkpoint(
        100,
        tip_hash,
        tree.smt_root(),
        tree.state_root_v2(),
        80_000_000_000_000,
        0,
    );
    let verifier = LightVerifier::new();

    let t_proof_start = Instant::now();
    let verdict = verifier
        .verify_account_proof_with_anchor(&proof, &anchor)
        .expect("verify proof");
    let proof_verify_us = t_proof_start.elapsed().as_micros();
    assert!(verdict.valid);

    // Measure header PoW + linkage verification
    let genesis = make_header(0, "0".repeat(64), 1_700_000_000, 16, alice.clone());
    let mut chain = HeaderChain::from_genesis(genesis.clone()).unwrap();
    let hdr1 = make_header(
        1,
        genesis.block_hash_hex(),
        1_700_000_020,
        16,
        alice.clone(),
    );
    let t_hdr_start = Instant::now();
    let outcome = chain
        .verify_and_insert_header(hdr1, 1_700_000_030)
        .expect("verify header");
    let header_verify_us = t_hdr_start.elapsed().as_micros();
    assert!(outcome.became_best_tip);

    // Estimated RAM footprint:
    // - HeaderNode struct size + TaktRxPoW scratchpad (32,768 * 8 = 262,144 bytes)
    let header_node_bytes = size_of::<HeaderNode>();
    let pow_scratchpad_bytes = 32_768 * size_of::<u64>();
    let estimated_verifier_ram_bytes =
        header_node_bytes * 2 + pow_scratchpad_bytes + json_proof_bytes;
    let os_peak_ram_bytes = takt_light::verifier::measure_process_peak_ram_bytes().unwrap_or(0);

    // Also verify single-thread helper & local trust rejection when store lacks anchor
    let single_verdict = verifier
        .verify_account_proof_single_thread(&proof, &anchor)
        .expect("single-thread verify");
    assert!(single_verdict.valid);
    let empty_store = CheckpointStore::new();
    let local_err = verifier
        .verify_account_proof_local_trust(&proof, &anchor, &empty_store)
        .unwrap_err();
    assert!(matches!(local_err, LightClientError::UntrustedRootSource));

    println!("=== takt-light Phase 2 Measurements ===");
    println!("raw_merkle_proof_bytes: {raw_proof_bytes}");
    println!("serialized_account_proof_json_bytes: {json_proof_bytes}");
    println!("header_node_struct_bytes: {header_node_bytes}");
    println!("pow_scratchpad_bytes: {pow_scratchpad_bytes}");
    println!("estimated_verifier_ram_bytes: {estimated_verifier_ram_bytes}");
    println!("os_peak_ram_bytes: {os_peak_ram_bytes}");
    println!("account_proof_verify_us: {proof_verify_us}");
    println!("header_pow_and_linkage_verify_us: {header_verify_us}");
}
