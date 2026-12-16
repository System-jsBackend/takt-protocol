use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use takt_core::constants::{MAINNET_CHAIN_ID, ML_DSA_65_PK_LEN, PULSE_PER_TAKT};
use takt_core::core2::{NetworkContext, NodeSyncMode};
use takt_core::crypto::derive_address_from_pubkey;
use takt_core::{AccountState, ChainState, ChannelState, ChannelStatus};
use takt_pruning::{
    dispatch_pruning_rpc, recover_or_cleanup, write_atomic_checkpoint, ArchiveResyncPlan,
    DifficultyHistoryEntry, EncryptedWalletBackup, PruningError, PruningPolicy, PruningRpcContext,
    RecoveryCheckpoint, ReorgRecovery, SnapshotVerifier, StateAvailability,
    StateAvailabilityStatus, StateSnapshot, WitnessUpdater, MAX_REORG_DEPTH,
};
use takt_state_tree::{AccountDelta, TaktStateTree};

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("takt_pruning_{label}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn addr_alice() -> String {
    derive_address_from_pubkey(&[1u8; ML_DSA_65_PK_LEN]).expect("alice pubkey")
}

fn addr_bob() -> String {
    derive_address_from_pubkey(&[2u8; ML_DSA_65_PK_LEN]).expect("bob pubkey")
}

fn addr_nobody() -> String {
    derive_address_from_pubkey(&[3u8; ML_DSA_65_PK_LEN]).expect("nobody pubkey")
}

fn sample_chain_state() -> (ChainState, Vec<DifficultyHistoryEntry>) {
    let alice = addr_alice();
    let bob = addr_bob();
    let mut state = ChainState::new(MAINNET_CHAIN_ID);
    state.height = 42;
    state.tip_hash = "ab".repeat(32);
    state.difficulty = 64;
    state.recent_timestamps = vec![1_797_300_000, 1_797_300_020, 1_797_300_040];
    state.cumulative_work = 42 * 64;
    state.total_minted_pulse = 100 * PULSE_PER_TAKT;
    state.total_burned_pulse = 5 * PULSE_PER_TAKT;

    state.accounts.insert(
        alice.clone(),
        AccountState {
            balance_pulse: 60 * PULSE_PER_TAKT,
            nonce: 3,
        },
    );
    state.accounts.insert(
        bob.clone(),
        AccountState {
            balance_pulse: 25 * PULSE_PER_TAKT,
            nonce: 1,
        },
    );
    state.channels.insert(
        "ch_001".to_string(),
        ChannelState {
            channel_id: "ch_001".to_string(),
            sender: alice,
            recipient: bob,
            deposit_pulse: 10 * PULSE_PER_TAKT,
            root_hash_hex: "cd".repeat(32),
            max_steps: 100,
            unit_price_pulse: 1_000,
            expires_at: 2_000_000_000,
            status: ChannelStatus::OPEN,
            settled_amount_pulse: 0,
            steps_settled: 0,
            opened_height: 10,
        },
    );

    let diff_hist = vec![
        DifficultyHistoryEntry {
            height: 41,
            timestamp: 1_797_300_020,
            difficulty: 64,
            block_hash: "aa".repeat(32),
        },
        DifficultyHistoryEntry {
            height: 42,
            timestamp: 1_797_300_040,
            difficulty: 64,
            block_hash: "ab".repeat(32),
        },
    ];

    (state, diff_hist)
}

#[test]
fn deterministic_snapshots_and_chunk_verification() {
    let (state, diff_hist) = sample_chain_state();
    let genesis_hex = "11".repeat(32);

    let snap_a = StateSnapshot::from_chain_state(&state, &genesis_hex, diff_hist.clone())
        .expect("snapshot A");
    let snap_b =
        StateSnapshot::from_chain_state(&state, &genesis_hex, diff_hist).expect("snapshot B");

    assert_eq!(
        snap_a.canonical_bytes().unwrap(),
        snap_b.canonical_bytes().unwrap()
    );
    assert_eq!(
        snap_a.snapshot_hash_hex().unwrap(),
        snap_b.snapshot_hash_hex().unwrap()
    );

    // Small chunk size to force multi-chunk splitting and per-chunk SHA3-256 verification.
    let (manifest, chunks) = snap_a.to_chunks(256).expect("chunking");
    assert!(chunks.len() > 2);
    for (idx, chunk) in chunks.iter().enumerate() {
        SnapshotVerifier::verify_chunk(chunk, Some(&manifest.chunk_hashes[idx]))
            .expect("valid chunk");
    }

    let ctx = NetworkContext::new(MAINNET_CHAIN_ID, genesis_hex);
    let verified =
        SnapshotVerifier::verify_manifest_and_chunks(&manifest, &chunks, Some(&ctx), Some(100))
            .expect("manifest + chunks verified");
    assert_eq!(verified.state_root_v2, snap_a.state_root_v2);
    assert!(verified.conservation_report().unwrap().conserved);
}

#[test]
fn corrupted_snapshot_rejection() {
    let (state, diff_hist) = sample_chain_state();
    let genesis_hex = "11".repeat(32);
    let snap = StateSnapshot::from_chain_state(&state, &genesis_hex, diff_hist).expect("snapshot");
    let (manifest, mut chunks) = snap.to_chunks(256).expect("chunks");

    // 1. Corrupt a chunk payload byte -> ChunkVerificationFailed
    chunks[0].data[0] ^= 0xff;
    let err = SnapshotVerifier::verify_manifest_and_chunks(&manifest, &chunks, None, None)
        .expect_err("corrupted chunk must fail");
    assert!(matches!(err, PruningError::ChunkVerificationFailed { .. }));

    // 2. Tamper state_root_v2 -> StateRootV2Mismatch
    let mut bad_v2 = snap.clone();
    bad_v2.state_root_v2 = "ff".repeat(32);
    let err = SnapshotVerifier::verify_snapshot(&bad_v2, None, None)
        .expect_err("bad state_root_v2 must fail");
    assert!(matches!(err, PruningError::StateRootV2Mismatch { .. }));

    // 3. Conservation violation (inflate balance without minted) -> ConservationViolation
    let mut bad_supply_state = state.clone();
    bad_supply_state
        .accounts
        .get_mut(&addr_bob())
        .unwrap()
        .balance_pulse += 1;
    let bad_supply_snap =
        StateSnapshot::from_chain_state(&bad_supply_state, &genesis_hex, vec![]).unwrap();
    let err = SnapshotVerifier::verify_snapshot(&bad_supply_snap, None, None)
        .expect_err("conservation violation must fail");
    assert!(matches!(err, PruningError::ConservationViolation(_)));

    // 4. Chain context mismatch -> ChainContextMismatch
    let wrong_ctx = NetworkContext::new(MAINNET_CHAIN_ID + 1, genesis_hex);
    let err = SnapshotVerifier::verify_snapshot(&snap, Some(&wrong_ctx), None)
        .expect_err("wrong chain_id must fail");
    assert!(matches!(err, PruningError::ChainContextMismatch(_)));

    // 5. Missing difficulty history on non-genesis -> InvalidDifficultyHistory
    let mut no_hist_state = state;
    no_hist_state.recent_timestamps.clear();
    let no_hist_snap =
        StateSnapshot::from_chain_state(&no_hist_state, "11".repeat(32), vec![]).unwrap();
    let err = SnapshotVerifier::verify_snapshot(&no_hist_snap, None, None)
        .expect_err("missing difficulty history must fail");
    assert!(matches!(err, PruningError::InvalidDifficultyHistory(_)));
}

#[test]
fn reorg_policy_and_atomic_recovery() {
    // Default policy has pruning disabled and no 7-day auto-delete rule.
    let default_policy = PruningPolicy::default();
    assert!(!default_policy.pruning_enabled);
    assert_eq!(default_policy.sync_mode, NodeSyncMode::Full);
    assert!(default_policy.auto_delete_after_days.is_none());
    assert_eq!(
        default_policy.safe_prune_below_height(50_000).unwrap(),
        None
    );

    // 7-day auto-delete rule must be explicitly rejected.
    let mut bad_policy = PruningPolicy::pruned_default();
    bad_policy.auto_delete_after_days = Some(7);
    assert!(matches!(
        bad_policy.validate(),
        Err(PruningError::PolicyViolation(_))
    ));

    // Pruned policy respects MAX_REORG_DEPTH.
    let pruned_policy = PruningPolicy::pruned_default();
    assert_eq!(
        pruned_policy.safe_prune_below_height(25_000).unwrap(),
        Some(25_000 - MAX_REORG_DEPTH)
    );

    // Reorg rollback on TaktStateTree via ReorgRecovery.
    let (state, diff_hist) = sample_chain_state();
    let mut tree = TaktStateTree::from_chain_state(&state).unwrap();
    let root_at_42 = tree.state_root_v2_hex();
    let mut reorg = ReorgRecovery::new(42, MAX_REORG_DEPTH);

    let alice = addr_alice();
    let prev_alice = state.accounts.get(&alice).cloned();
    let new_alice = AccountState {
        balance_pulse: 50 * PULSE_PER_TAKT,
        nonce: 4,
    };
    tree.apply_block_delta(
        43,
        "ac".repeat(32),
        &[AccountDelta {
            address: &alice,
            previous: prev_alice,
            updated: Some(new_alice),
        }],
        &[],
        state.total_minted_pulse + 8 * PULSE_PER_TAKT,
        state.total_burned_pulse,
    )
    .unwrap();
    let undo_43 = tree.export_undo_entries().pop().expect("undo entry");
    reorg.push_undo(undo_43);
    assert_ne!(tree.state_root_v2_hex(), root_at_42);

    reorg.rollback_state_tree(&mut tree, 42).unwrap();
    assert_eq!(tree.height, 42);
    assert_eq!(tree.state_root_v2_hex(), root_at_42);

    // Atomic checkpoint write + crash cleanup recovery.
    let dir = make_temp_dir("atomic");
    let snap = StateSnapshot::from_chain_state(&state, "11".repeat(32), diff_hist).unwrap();
    let (manifest, _) = snap.to_chunks(1024).unwrap();
    let cp = RecoveryCheckpoint::from_manifest(&manifest, 0).unwrap();
    write_atomic_checkpoint(&dir, &cp, &manifest).unwrap();

    // Simulate crash leaving stale .tmp files behind.
    fs::write(
        dir.join("recovery_checkpoint.json.tmp"),
        b"{corrupt_partial",
    )
    .unwrap();
    fs::write(dir.join("snapshot_manifest.json.tmp"), b"{corrupt_partial").unwrap();

    let recovered = recover_or_cleanup(&dir).unwrap().expect("checkpoint");
    assert_eq!(recovered, cp);
    assert!(!dir.join("recovery_checkpoint.json.tmp").exists());
    assert!(!dir.join("snapshot_manifest.json.tmp").exists());

    // Archive resync plan for pruned height.
    let avail = StateAvailability {
        sync_mode: NodeSyncMode::Pruned,
        earliest_available_height: 5_000,
        tip_height: 25_000,
        latest_snapshot_height: Some(5_000),
        undo_min_height: 5_000,
    };
    assert_eq!(
        avail.check_height(5_000),
        StateAvailabilityStatus::AvailableLocally
    );
    let plan = ArchiveResyncPlan::for_missing_height(&avail, 1_000).expect("resync plan");
    assert!(plan.requires_archive_peer);
    assert_eq!(plan.recommended_sync_mode, NodeSyncMode::Archive);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn witness_update_and_wallet_backup_with_birthday() {
    let (state, diff_hist) = sample_chain_state();
    let snap = StateSnapshot::from_chain_state(&state, "11".repeat(32), diff_hist).unwrap();

    let alice = addr_alice();
    let missing = addr_nobody();
    let witnesses = WitnessUpdater::update_from_snapshot(&snap, &[&alice, &missing]).unwrap();
    assert_eq!(witnesses.len(), 2);
    assert!(witnesses[0].proof.exists);
    assert!(!witnesses[1].proof.exists);
    assert!(WitnessUpdater::verify_witness(&witnesses[0], &snap.state_root_v2).unwrap());
    assert!(WitnessUpdater::verify_witness(&witnesses[1], &snap.state_root_v2).unwrap());

    // Encrypted wallet backup with birthday_height.
    let payload = br#"{"shielded_notes":[{"height":42,"value":5000}]}"#;
    let mut backup = EncryptedWalletBackup::seal(
        MAINNET_CHAIN_ID,
        40,
        42,
        payload,
        b"strong-passphrase",
        [7u8; 16],
        [9u8; 16],
    )
    .unwrap();
    assert_eq!(backup.birthday_height, 40);
    assert_eq!(backup.open(b"strong-passphrase").unwrap(), payload.to_vec());
    assert!(matches!(
        backup.open(b"wrong-passphrase"),
        Err(PruningError::WalletBackup(_))
    ));

    // Tampering birthday_height breaks MAC authentication.
    backup.birthday_height = 0;
    assert!(matches!(
        backup.open(b"strong-passphrase"),
        Err(PruningError::WalletBackup(_))
    ));
}

#[test]
fn dry_run_pruning_on_synthetic_temp_db() {
    let dir = make_temp_dir("dry_run");
    fs::create_dir_all(dir.join("blocks")).unwrap();
    fs::create_dir_all(dir.join("undo")).unwrap();
    fs::create_dir_all(dir.join("state")).unwrap();

    // Synthetic files below and above safe_prune_below_height (25_000 - 20_000 = 5_000).
    fs::write(dir.join("blocks").join("block_100.blk"), vec![1u8; 1024]).unwrap();
    fs::write(dir.join("blocks").join("block_6000.blk"), vec![2u8; 2048]).unwrap();
    fs::write(dir.join("undo").join("undo_100.dat"), vec![3u8; 512]).unwrap();
    fs::write(dir.join("undo").join("undo_6000.dat"), vec![4u8; 512]).unwrap();
    fs::write(dir.join("state").join("smt.db"), vec![5u8; 4096]).unwrap();

    // Default policy (pruning_enabled = false) reclaims 0 bytes.
    let disabled_report = PruningPolicy::default()
        .dry_run_on_dir(&dir, 25_000)
        .unwrap();
    assert_eq!(disabled_report.estimated_reclaimable_bytes, 0);
    assert_eq!(disabled_report.current_disk_usage.total_bytes, 8192);

    // Pruned policy dry-run identifies only height < 5_000 (1024 + 512 = 1536 bytes) and deletes nothing.
    let pruned_report = PruningPolicy::pruned_default()
        .dry_run_on_dir(&dir, 25_000)
        .unwrap();
    assert_eq!(pruned_report.safe_prune_below_height, Some(5_000));
    assert_eq!(pruned_report.prunable_block_files, 1);
    assert_eq!(pruned_report.prunable_undo_files, 1);
    assert_eq!(pruned_report.estimated_reclaimable_bytes, 1536);
    assert!(!pruned_report.auto_delete_days_rule_present);

    // Confirm files still exist on disk after dry-run.
    assert!(dir.join("blocks").join("block_100.blk").exists());
    assert!(dir.join("undo").join("undo_100.dat").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rpc_read_only_enforcement() {
    let (state, diff_hist) = sample_chain_state();
    let genesis_hex = "11".repeat(32);
    let snap = StateSnapshot::from_chain_state(&state, &genesis_hex, diff_hist).unwrap();
    let (manifest, chunks) = snap.to_chunks(512).unwrap();
    let cp = RecoveryCheckpoint::from_manifest(&manifest, 0).unwrap();

    let ctx = PruningRpcContext {
        policy: PruningPolicy::default(),
        availability: StateAvailability {
            sync_mode: NodeSyncMode::Full,
            earliest_available_height: 0,
            tip_height: state.height,
            latest_snapshot_height: Some(state.height),
            undo_min_height: 0,
        },
        disk_usage: Default::default(),
        manifest: Some(manifest.clone()),
        chunks,
        recovery_checkpoint: Some(cp),
        expected_context: Some(NetworkContext::new(MAINNET_CHAIN_ID, genesis_hex)),
    };

    let info = dispatch_pruning_rpc("takt_getSnapshotInfo", &json!({}), &ctx).unwrap();
    assert_eq!(info["height"], 42);
    assert_eq!(info["available"], true);

    let m_val = dispatch_pruning_rpc("takt_getSnapshotManifest", &json!({}), &ctx).unwrap();
    assert_eq!(m_val["snapshotHashHex"], manifest.snapshot_hash_hex);

    let c_val =
        dispatch_pruning_rpc("takt_getSnapshotChunk", &json!({"chunkIndex": 0}), &ctx).unwrap();
    assert_eq!(c_val["chunkIndex"], 0);

    let v_val = dispatch_pruning_rpc("takt_verifySnapshot", &json!({}), &ctx).unwrap();
    assert_eq!(v_val["verified"], true);

    let p_val = dispatch_pruning_rpc("takt_getPruningStatus", &json!({}), &ctx).unwrap();
    assert_eq!(p_val["autoDeleteDaysRulePresent"], false);
    assert_eq!(p_val["maxReorgDepth"], MAX_REORG_DEPTH);

    let r_val = dispatch_pruning_rpc("takt_getRecoveryStatus", &json!({}), &ctx).unwrap();
    assert_eq!(r_val["tipHeight"], 42);

    // Explicit rejection of external RPC mutation/delete attempts.
    for forbidden in [
        "takt_pruneBlocks",
        "takt_deleteSnapshot",
        "takt_setPruningPolicy",
        "takt_restoreSnapshot",
        "takt_commitCheckpoint",
    ] {
        let err = dispatch_pruning_rpc(forbidden, &json!({}), &ctx)
            .expect_err("mutation RPC must be rejected");
        assert!(matches!(err, PruningError::RpcMutationRejected(_)));
    }
}
