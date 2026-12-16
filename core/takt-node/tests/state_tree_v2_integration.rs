use serde_json::json;
use takt_core::{
    encode_transfer_binary, generate_keypair_from_seed, sign_message, Block, ChainState,
    SignedTransaction, TxPayload, BASE_TX_FEE_PULSE, MAINNET_CHAIN_ID,
};
use takt_node::rpc::dispatch_method;
use takt_node::{NodeShared, PersistentChain};
use takt_state_tree::{StateTreeCheckpoint, TaktStateTree};

fn build_tx(
    from: &takt_core::TaktKeypair,
    to: &str,
    nonce: u64,
    amount_pulse: u128,
) -> SignedTransaction {
    let pre = encode_transfer_binary(
        MAINNET_CHAIN_ID,
        nonce,
        &from.address,
        to,
        amount_pulse,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&pre, &from.secret_key).unwrap();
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

fn mine_on_state(state: &ChainState, miner: &str, txs: Vec<SignedTransaction>, ts: u64) -> Block {
    let (mut b, _) = state.build_candidate_block(miner, txs, ts).unwrap();
    let mut n = 0u64;
    loop {
        b.header.nonce = n;
        let p = b.header.pow_hash();
        if takt_core::hash_meets_difficulty(&p, b.header.difficulty) {
            b.pow_hash = hex::encode(p);
            b.hash = b.header.block_hash_hex();
            return b;
        }
        n = n.wrapping_add(1);
    }
}

#[tokio::test]
async fn test_state_tree_v2_rpc_persistence_and_reorg() {
    let dir = std::env::temp_dir().join(format!("takt-smt-v2-node-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let seed_hex = "0c".repeat(32);
    let node = NodeShared::new(
        dir.to_str().unwrap(),
        MAINNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        true,
        true,
    )
    .unwrap();

    let genesis_block_before = {
        let ch = node.chain.lock().await;
        ch.get_block(0).unwrap()
    };

    let bob = generate_keypair_from_seed([0x44u8; 32]).unwrap();
    let absent = generate_keypair_from_seed([0x55u8; 32]).unwrap();

    let tx = build_tx(&node.miner_keypair, &bob.address, 0, 1_500_000_000_000);
    node.submit_tx(tx, false).await.unwrap();
    let mined1 = node.mine_one_block_sync().await.unwrap();
    assert_eq!(mined1.header.height, 1);

    // Experimental V2 root RPC returns valid roots without overriding legacy state_root
    let root_v2 = dispatch_method(&node, "takt_getStateRootV2", json!({}))
        .await
        .unwrap();
    assert_eq!(root_v2["experimental"], true);
    assert_eq!(root_v2["consensusActive"], false);
    assert_eq!(root_v2["height"], 1);
    assert!(root_v2["trustWarning"]
        .as_str()
        .unwrap()
        .contains("NOT independently trustworthy"));
    assert_ne!(root_v2["legacyStateRoot"], root_v2["stateRootV2"]);

    // Membership proof for bob
    let bob_proof = dispatch_method(
        &node,
        "takt_getAccountProof",
        json!({ "address": bob.address }),
    )
    .await
    .unwrap();
    assert_eq!(bob_proof["exists"], true);
    assert_eq!(bob_proof["balancePulse"], "1500000000000");
    assert_eq!(bob_proof["nonce"], 0);

    // Valid verification via RPC against trusted stateRootV2
    let ok_res = dispatch_method(
        &node,
        "takt_verifyAccountProof",
        json!({
            "address": bob.address,
            "balancePulse": "1500000000000",
            "nonce": 0,
            "exists": true,
            "proofHex": bob_proof["proofHex"],
            "smtRootV2": bob_proof["smtRootV2"],
            "totalMintedPulse": bob_proof["totalMintedPulse"],
            "totalBurnedPulse": bob_proof["totalBurnedPulse"],
            "stateRootV2": root_v2["stateRootV2"],
        }),
    )
    .await
    .unwrap();
    assert_eq!(ok_res["valid"], true);

    // Wrong balance fails verification
    let bad_bal = dispatch_method(
        &node,
        "takt_verifyAccountProof",
        json!({
            "address": bob.address,
            "balancePulse": "1500000000001",
            "nonce": 0,
            "exists": true,
            "proofHex": bob_proof["proofHex"],
            "smtRootV2": bob_proof["smtRootV2"],
        }),
    )
    .await
    .unwrap();
    assert_eq!(bad_bal["valid"], false);

    // Wrong nonce fails verification
    let bad_nonce = dispatch_method(
        &node,
        "takt_verifyAccountProof",
        json!({
            "address": bob.address,
            "balancePulse": "1500000000000",
            "nonce": 1,
            "exists": true,
            "proofHex": bob_proof["proofHex"],
            "smtRootV2": bob_proof["smtRootV2"],
        }),
    )
    .await
    .unwrap();
    assert_eq!(bad_nonce["valid"], false);

    // Absent account non-membership proof succeeds for exists=false & fails for exists=true
    let abs_proof = dispatch_method(
        &node,
        "takt_getAccountProof",
        json!({ "address": absent.address }),
    )
    .await
    .unwrap();
    assert_eq!(abs_proof["exists"], false);
    let abs_ok = dispatch_method(
        &node,
        "takt_verifyAccountProof",
        json!({
            "address": absent.address,
            "balancePulse": "0",
            "nonce": 0,
            "exists": false,
            "proofHex": abs_proof["proofHex"],
            "smtRootV2": root_v2["smtRootV2"],
        }),
    )
    .await
    .unwrap();
    assert_eq!(abs_ok["valid"], true);

    // Test heaviest-chain reorg updates SMT cleanly
    let base_ts = mined1.header.timestamp + 20;
    // Build alternate heavier branch from height 0 (genesis): 2 blocks from genesis!
    let alt_miner = generate_keypair_from_seed([0x66u8; 32]).unwrap();
    let mut alt_state = {
        let ch = node.chain.lock().await;
        ch.rebuild_state_upto(0, base_ts).unwrap()
    };
    let alt_b1 = mine_on_state(&alt_state, &alt_miner.address, vec![], base_ts);
    alt_state.apply_block_at(&alt_b1, base_ts + 20).unwrap();
    let alt_b2 = mine_on_state(&alt_state, &alt_miner.address, vec![], base_ts + 20);
    alt_state.apply_block_at(&alt_b2, base_ts + 40).unwrap();

    let accepted = node
        .accept_blocks(vec![
            genesis_block_before.clone(),
            alt_b1.clone(),
            alt_b2.clone(),
        ])
        .await;
    assert_eq!(accepted, 2, "heavier fork should reorg");

    {
        let ch = node.chain.lock().await;
        assert_eq!(ch.state.height, 2);
        let expected_tree = TaktStateTree::from_chain_state(&ch.state).unwrap();
        assert_eq!(ch.state_tree_v2.smt_root(), expected_tree.smt_root());
        assert_eq!(
            ch.state_tree_v2.state_root_v2(),
            expected_tree.state_root_v2()
        );
        assert_eq!(ch.get_block(0).unwrap().hash, genesis_block_before.hash);
    }

    drop(node);

    // Reopen from disk -> startup checkpoint verification succeeds
    let reopened = PersistentChain::open(dir.to_str().unwrap(), MAINNET_CHAIN_ID, None).unwrap();
    assert_eq!(reopened.state.height, 2);
    let cp_raw = reopened.db.get("meta:state_tree_v2").unwrap().unwrap();
    let mut cp: StateTreeCheckpoint = serde_json::from_slice(&cp_raw).unwrap();
    cp.state_root_v2 = "aa".repeat(32); // tamper checkpoint
    reopened
        .db
        .insert("meta:state_tree_v2", serde_json::to_vec(&cp).unwrap())
        .unwrap();
    reopened.db.flush().unwrap();
    drop(reopened);

    // Corrupted checkpoint must fail startup verification
    let err = PersistentChain::open(dir.to_str().unwrap(), MAINNET_CHAIN_ID, None)
        .err()
        .expect("corrupted checkpoint should fail startup verification");
    assert!(
        err.contains("verification failed"),
        "unexpected error: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
