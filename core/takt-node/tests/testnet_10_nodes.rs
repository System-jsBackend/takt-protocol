use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use takt_core::constants::{BASE_TX_FEE_PULSE, MAINNET_CHAIN_ID, PULSE_PER_TAKT, TESTNET_CHAIN_ID};
use takt_core::core2::NodeSyncMode;
use takt_core::crypto::{generate_keypair_from_seed, sign_message};
use takt_core::pow::hash_meets_difficulty;
use takt_core::state::{Block, ChainState};
use takt_core::wire::{encode_transfer_binary, SignedTransaction, TxPayload};
use takt_light::{CheckpointStore, HeaderChain, LightVerifier};
use takt_node::rpc::dispatch_method;
use takt_node::{NodeConfig, NodeShared};
use takt_pruning::{
    recover_or_cleanup, write_atomic_checkpoint, PruningPolicy, RecoveryCheckpoint,
    SnapshotVerifier, StateSnapshot,
};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("takt_{prefix}_{nanos}"));
    let _ = fs::remove_dir_all(&p);
    p
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += dir_size_bytes(&p);
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

fn mine_block(b: &mut Block) {
    while !hash_meets_difficulty(&b.header.pow_hash(), b.header.difficulty) {
        b.header.nonce += 1;
    }
    b.hash = b.header.block_hash_hex();
    b.pow_hash = hex::encode(b.header.pow_hash());
}

fn make_signed_transfer(
    chain_id: u64,
    nonce: u64,
    sender: &str,
    recipient: &str,
    amount: u128,
    pubkey: &[u8],
    secret_key: &[u8],
) -> SignedTransaction {
    let pre = encode_transfer_binary(
        chain_id,
        nonce,
        sender,
        recipient,
        amount,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&pre, secret_key).unwrap();
    SignedTransaction {
        chain_id,
        nonce,
        payload: TxPayload::Transfer {
            sender: sender.to_string(),
            recipient: recipient.to_string(),
            amount_pulse: amount.to_string(),
            fee_pulse: BASE_TX_FEE_PULSE.to_string(),
        },
        public_key_hex: hex::encode(pubkey),
        signature_hex: hex::encode(sig),
    }
}

fn measure_peak_ram_bytes() -> u64 {
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        #[allow(non_snake_case)]
        struct ProcessMemoryCounters {
            cb: u32,
            PageFaultCount: u32,
            PeakWorkingSetSize: usize,
            WorkingSetSize: usize,
            QuotaPeakPagedPoolUsage: usize,
            QuotaPagedPoolUsage: usize,
            QuotaPeakNonPagedPoolUsage: usize,
            QuotaNonPagedPoolUsage: usize,
            PagefileUsage: usize,
            PeakPagefileUsage: usize,
        }
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmemCounters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        let mut c = ProcessMemoryCounters {
            cb: core::mem::size_of::<ProcessMemoryCounters>() as u32,
            PageFaultCount: 0,
            PeakWorkingSetSize: 0,
            WorkingSetSize: 0,
            QuotaPeakPagedPoolUsage: 0,
            QuotaPagedPoolUsage: 0,
            QuotaPeakNonPagedPoolUsage: 0,
            QuotaNonPagedPoolUsage: 0,
            PagefileUsage: 0,
            PeakPagefileUsage: 0,
        };
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
        if ok != 0 {
            c.PeakWorkingSetSize as u64
        } else {
            0
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        0
    }
}

#[tokio::test]
async fn test_10_logical_node_synthetic_testnet_partition_reorg_and_restart() {
    let base_dir = temp_dir("testnet_10_nodes");
    fs::create_dir_all(&base_dir).unwrap();

    // Synthetic keys only (NEVER real user keys or mainnet balances)
    let miner_kps = [
        generate_keypair_from_seed([101u8; 32]).unwrap(),
        generate_keypair_from_seed([102u8; 32]).unwrap(),
        generate_keypair_from_seed([103u8; 32]).unwrap(),
    ];
    let recipient_kp = generate_keypair_from_seed([104u8; 32]).unwrap();
    let miner0_seed_hex = hex::encode([101u8; 32]);

    // 7 full-state persistent NodeShared instances: 3 Miners + 3 Normal Full + 1 Archive
    let node_names = [
        "miner-0",
        "miner-1",
        "miner-2",
        "full-0",
        "full-1",
        "full-2",
        "archive-0",
    ];
    let mut full_nodes: Vec<Arc<NodeShared>> = Vec::with_capacity(node_names.len());
    let miner0 = NodeShared::from_config(NodeConfig {
        data_dir: base_dir.join(node_names[0]).to_str().unwrap().to_string(),
        chain_id: TESTNET_CHAIN_ID,
        miner_seed_hex: Some(miner0_seed_hex.clone()),
        miner_address_override: None,
        init_genesis: true,
        is_mining: false,
        experimental_core2_rpc: true,
    })
    .unwrap();
    let genesis = { miner0.chain.lock().await.get_block(0).unwrap() };
    let genesis_hash = genesis.hash.clone();
    full_nodes.push(miner0);

    for (idx, name) in node_names.iter().enumerate().skip(1) {
        let n = NodeShared::from_config(NodeConfig {
            data_dir: base_dir.join(name).to_str().unwrap().to_string(),
            chain_id: TESTNET_CHAIN_ID,
            miner_seed_hex: Some(hex::encode([101u8 + idx as u8; 32])),
            miner_address_override: None,
            init_genesis: false,
            is_mining: false,
            experimental_core2_rpc: true,
        })
        .unwrap();
        assert_eq!(n.accept_blocks(vec![genesis.clone()]).await, 1);
        full_nodes.push(n);
    }

    // 2 Light Client nodes (takt-light)
    let mut light_clients = vec![
        HeaderChain::from_genesis(genesis.header.clone()).unwrap(),
        HeaderChain::from_genesis(genesis.header.clone()).unwrap(),
    ];

    // 1 Experimental Pruned node policy/snapshot verifier (pruning_enabled = false by default)
    let pruned_policy = PruningPolicy {
        sync_mode: NodeSyncMode::Pruned,
        ..PruningPolicy::default()
    };
    assert!(!pruned_policy.pruning_enabled);

    // Phase A: Mine 5 blocks on Miner-0 carrying 50 synthetic transfers (10 tx/block)
    let t_start = std::time::Instant::now();
    let mut main_blocks: Vec<Block> = Vec::new();
    let mut total_txs = 0u64;
    let mut nonce = 0u64;
    for blk_idx in 1..=5u64 {
        let ts = genesis.header.timestamp + blk_idx * 20;
        for _ in 0..10 {
            let tx = make_signed_transfer(
                TESTNET_CHAIN_ID,
                nonce,
                &miner_kps[0].address,
                &recipient_kp.address,
                PULSE_PER_TAKT / 10,
                &miner_kps[0].public_key,
                &miner_kps[0].secret_key,
            );
            full_nodes[0].submit_tx(tx, false).await.unwrap();
            nonce += 1;
            total_txs += 1;
        }
        let blk = {
            let ch = full_nodes[0].chain.lock().await;
            let mempool = {
                let mut mp = full_nodes[0].mempool.lock().await;
                std::mem::take(&mut *mp)
            };
            let (mut candidate, _next_state) = ch
                .state
                .build_candidate_block(&miner_kps[0].address, mempool, ts)
                .unwrap();
            assert_eq!(candidate.txs.len(), 10);
            mine_block(&mut candidate);
            candidate
        };
        assert_eq!(full_nodes[0].accept_blocks(vec![blk.clone()]).await, 1);
        main_blocks.push(blk);
    }
    let build_mine_ms = t_start.elapsed().as_millis();

    // Propagate blocks 1..=5 to Full nodes, Archive node, and 2 Light clients
    let t_sync = std::time::Instant::now();
    for node in full_nodes.iter().skip(1) {
        assert_eq!(node.accept_blocks(main_blocks.clone()).await, 5);
    }
    for lc in &mut light_clients {
        for blk in &main_blocks {
            lc.verify_and_insert_header(blk.header.clone(), blk.header.timestamp + 5)
                .unwrap();
        }
    }
    let sync_ms = t_sync.elapsed().as_millis();

    let (tip_height, tip_hash, tip_state_root, tip_v2, tip_smt, snap, tip_minted, tip_burned) = {
        let ch = full_nodes[0].chain.lock().await;
        let s = StateSnapshot::from_chain_state(&ch.state, &genesis_hash, Vec::new()).unwrap();
        (
            ch.state.height,
            ch.state.tip_hash.clone(),
            ch.state.compute_state_root(),
            ch.state_tree_v2.state_root_v2(),
            ch.state_tree_v2.smt_root(),
            s,
            ch.state.total_minted_pulse,
            ch.state.total_burned_pulse,
        )
    };

    // Verify all 7 full/miner/archive nodes and 2 light clients converged identically
    for (idx, n) in full_nodes.iter().enumerate() {
        let ch = n.chain.lock().await;
        assert_eq!(ch.state.height, tip_height, "node {idx} height mismatch");
        assert_eq!(ch.state.tip_hash, tip_hash, "node {idx} tip mismatch");
        assert_eq!(ch.state.compute_state_root(), tip_state_root);
        assert_eq!(ch.state_tree_v2.state_root_v2(), tip_v2);
    }
    for lc in &light_clients {
        assert_eq!(lc.best_tip().header.height, 5);
        assert_eq!(hex::encode(lc.best_tip().block_hash), tip_hash);
    }

    // Verify Node #10 (Experimental Pruned snapshot & atomic checkpoint verification + Light client proof check)
    let (manifest, chunks) = snap.to_chunks(4096).unwrap();
    let recovered_snap =
        SnapshotVerifier::verify_manifest_and_chunks(&manifest, &chunks, None, None).unwrap();
    assert_eq!(recovered_snap.state_root_v2, hex::encode(tip_v2));

    let mut anchors = CheckpointStore::new();
    let tip_hash_bytes: [u8; 32] = hex::decode(&tip_hash).unwrap().try_into().unwrap();
    let anchor =
        anchors.insert_checkpoint(5, tip_hash_bytes, tip_smt, tip_v2, tip_minted, tip_burned);
    let proof = {
        let ch = full_nodes[6].chain.lock().await;
        ch.state_tree_v2
            .get_account_proof(
                &recipient_kp.address,
                ch.state.accounts.get(&recipient_kp.address),
            )
            .unwrap()
    };
    let verdict = LightVerifier::new()
        .verify_account_proof_local_trust(&proof, &anchor, &anchors)
        .unwrap();
    assert!(verdict.valid && verdict.trusted_root_used);

    // Phase B: Network Partition & Rejoin (Miner-1 builds 6 fast blocks of higher cumulative work;
    // on rejoin Miner-0 and Archive-0 switch to heaviest fork & preserve genesis hash + V2 parity)
    let mut fork_state = ChainState::new(TESTNET_CHAIN_ID);
    fork_state
        .apply_block_at(&genesis, genesis.header.timestamp)
        .unwrap();
    let mut fork_blocks = Vec::new();
    for step in 1..=6u64 {
        let ts = genesis.header.timestamp + step * 5;
        let (mut blk, _) = fork_state
            .build_candidate_block(&miner_kps[1].address, vec![], ts)
            .unwrap();
        mine_block(&mut blk);
        fork_state.apply_block_at(&blk, ts).unwrap();
        fork_blocks.push(blk);
    }
    assert!(fork_state.cumulative_work > full_nodes[0].chain.lock().await.state.cumulative_work);

    assert_eq!(full_nodes[0].accept_blocks(fork_blocks.clone()).await, 6);
    assert_eq!(full_nodes[6].accept_blocks(fork_blocks.clone()).await, 6);
    {
        let ch0 = full_nodes[0].chain.lock().await;
        let ch6 = full_nodes[6].chain.lock().await;
        assert_eq!(ch0.state.tip_hash, fork_state.tip_hash);
        assert_eq!(
            ch0.state_tree_v2.state_root_v2(),
            ch6.state_tree_v2.state_root_v2()
        );

        let sum_balances: u128 = ch0.state.accounts.values().map(|a| a.balance_pulse).sum();
        assert_eq!(
            sum_balances + ch0.state.total_burned_pulse,
            ch0.state.total_minted_pulse
        );
        assert_eq!(ch0.get_block(0).unwrap().hash, genesis_hash);
    }

    // Phase C: Node Restart & Atomic Checkpoint Recovery timing
    drop(full_nodes);
    let t_restart = std::time::Instant::now();
    let restarted = NodeShared::from_config(NodeConfig {
        data_dir: base_dir.join("archive-0").to_str().unwrap().to_string(),
        chain_id: TESTNET_CHAIN_ID,
        miner_seed_hex: Some(hex::encode([107u8; 32])),
        miner_address_override: None,
        init_genesis: false,
        is_mining: false,
        experimental_core2_rpc: true,
    })
    .unwrap();
    let restart_ms = t_restart.elapsed().as_millis();
    assert_eq!(
        restarted.chain.lock().await.state.tip_hash,
        fork_state.tip_hash
    );

    // Atomic checkpoint commit / stale temp cleanup test
    let cp_dir = base_dir.join("recovery-cp");
    let rec_cp = RecoveryCheckpoint::from_manifest(&manifest, 0).unwrap();
    write_atomic_checkpoint(&cp_dir, &rec_cp, &manifest).unwrap();
    fs::write(
        cp_dir.join("recovery_checkpoint.json.tmp"),
        b"corrupt-partial-write",
    )
    .unwrap();
    let loaded_cp = recover_or_cleanup(&cp_dir).unwrap().expect("recovered cp");
    assert_eq!(loaded_cp.tip_hash, rec_cp.tip_hash);

    // Phase D: Mainnet safety gate test -> Mainnet MUST reject experimental_core2_rpc even if requested!
    let mainnet_shared = NodeShared::from_config(NodeConfig {
        data_dir: base_dir.join("mainnet-gate").to_str().unwrap().to_string(),
        chain_id: MAINNET_CHAIN_ID,
        miner_seed_hex: None,
        miner_address_override: None,
        init_genesis: true,
        is_mining: false,
        experimental_core2_rpc: true, // MUST be forced false!
    })
    .unwrap();
    assert!(!mainnet_shared.experimental_core2_rpc);
    let err_main = dispatch_method(&mainnet_shared, "takt_getPruningStatus", json!({}))
        .await
        .unwrap_err();
    assert!(
        err_main.contains("disabled") || err_main.contains("unknown RPC method"),
        "unexpected mainnet gate error: {err_main}"
    );

    // Testnet experimental RPC: works only when compiled with `testnet-experimental-rpc`
    #[cfg(feature = "testnet-experimental-rpc")]
    {
        let pruning_status = dispatch_method(&restarted, "takt_getPruningStatus", json!({}))
            .await
            .unwrap();
        assert_eq!(pruning_status["policy"]["pruningEnabled"], false);
        assert_eq!(pruning_status["autoDeleteDaysRulePresent"], false);
        let assets_list = dispatch_method(&restarted, "takt30_listAssets", json!({}))
            .await
            .unwrap();
        assert!(assets_list["assets"].is_array());
    }
    #[cfg(not(feature = "testnet-experimental-rpc"))]
    {
        let err_default = dispatch_method(&restarted, "takt_getPruningStatus", json!({}))
            .await
            .unwrap_err();
        assert!(err_default.contains("unknown RPC method"));
    }

    // Measure disk & RAM before cleanup
    let disk_bytes = dir_size_bytes(&base_dir);
    let peak_ram_bytes = measure_peak_ram_bytes();
    let tps = if build_mine_ms > 0 {
        (total_txs as f64) / ((build_mine_ms as f64) / 1000.0)
    } else {
        total_txs as f64
    };

    println!("=== 10-LOGICAL-NODE SYNTHETIC TESTNET MEASUREMENTS ===");
    println!("total_txs_processed: {total_txs}");
    println!("mine_and_apply_5blocks_ms: {build_mine_ms}");
    println!("effective_tps_with_pow: {tps:.2}");
    println!("sync_6_nodes_plus_2_lights_ms: {sync_ms}");
    println!("archive_restart_ms: {restart_ms}");
    println!("temp_disk_usage_bytes: {disk_bytes}");
    println!("os_peak_ram_bytes: {peak_ram_bytes}");

    drop(restarted);
    drop(mainnet_shared);
    let _ = fs::remove_dir_all(&base_dir);
}
