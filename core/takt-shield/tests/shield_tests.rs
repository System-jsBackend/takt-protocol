use takt_core::constants::{MAINNET_CHAIN_ID, PULSE_PER_TAKT, TESTNET_CHAIN_ID};
use takt_core::core2::ShieldedConfidentialityBackend;
use takt_shield::{
    build_confidential_spend_input, build_transfer_input, build_unshield_input,
    compute_transfer_sighash, ConfidentialCommitmentBackend, ConfidentialValueOpening,
    IncrementalCommitmentTree, Note, NoteCommitment, ShieldError, ShieldedPool, SpendingKey,
    TransparentPrototypeBackend,
};

const SANDBOX_CHAIN_ID: u64 = 999_001;

#[test]
fn test_mainnet_chain_id_rejected() {
    let err = ShieldedPool::new(MAINNET_CHAIN_ID).unwrap_err();
    assert!(matches!(
        err,
        ShieldError::MainnetForbidden(MAINNET_CHAIN_ID)
    ));

    let err2 = ShieldedPool::with_transparent_supply(MAINNET_CHAIN_ID, 1_000).unwrap_err();
    assert!(matches!(
        err2,
        ShieldError::MainnetForbidden(MAINNET_CHAIN_ID)
    ));

    assert!(ShieldedPool::new(TESTNET_CHAIN_ID).is_ok());
    assert!(ShieldedPool::new(SANDBOX_CHAIN_ID).is_ok());
}

#[test]
fn test_note_commitment_domain_separation_and_tamper_rejection() {
    let sk = SpendingKey::from_seed([1u8; 32]).expect("keypair");
    let note = Note::new(
        sk.owner_pk_hash(),
        5 * PULSE_PER_TAKT,
        [7u8; 32],
        b"invoice-42".to_vec(),
    )
    .expect("note");
    let cm = note.commitment().expect("cm");
    assert!(note.verify_commitment(&cm).expect("verify"));

    let mut tampered_value = note.clone();
    tampered_value.value_pulse += 1;
    assert!(!tampered_value.verify_commitment(&cm).expect("verify"));

    let mut tampered_memo = note.clone();
    tampered_memo.memo = b"invoice-43".to_vec();
    assert!(!tampered_memo.verify_commitment(&cm).expect("verify"));

    let mut tampered_rcm = note.clone();
    tampered_rcm.rcm[0] ^= 0xff;
    assert!(!tampered_rcm.verify_commitment(&cm).expect("verify"));

    let mut tampered_owner = note;
    tampered_owner.owner_pk_hash[0] ^= 0x01;
    assert!(!tampered_owner.verify_commitment(&cm).expect("verify"));
}

#[test]
fn test_viewing_key_vs_spending_key_separation() {
    let alice = SpendingKey::from_seed([2u8; 32]).expect("alice");
    let bob = SpendingKey::from_seed([3u8; 32]).expect("bob");

    let fvk = alice.full_viewing_key();
    let ivk = alice.incoming_viewing_key();
    assert_eq!(fvk.incoming_viewing_key(), ivk);

    let n1 = Note::new(
        alice.owner_pk_hash(),
        3 * PULSE_PER_TAKT,
        [10u8; 32],
        vec![],
    )
    .unwrap();
    let n2 = Note::new(
        alice.owner_pk_hash(),
        2 * PULSE_PER_TAKT,
        [11u8; 32],
        vec![],
    )
    .unwrap();
    let n_bob = Note::new(bob.owner_pk_hash(), 9 * PULSE_PER_TAKT, [12u8; 32], vec![]).unwrap();

    let cm1 = n1.commitment().unwrap();
    let cm_bob = n_bob.commitment().unwrap();

    assert!(fvk.open_note(&n1, &cm1).unwrap());
    assert!(ivk.open_note(&n1, &cm1).unwrap());
    assert!(!fvk.open_note(&n_bob, &cm_bob).unwrap());
    assert!(!ivk.open_note(&n_bob, &cm_bob).unwrap());

    let all_notes = [&n1, &n2, &n_bob];
    assert_eq!(fvk.verify_balance(all_notes).unwrap(), 5 * PULSE_PER_TAKT);
    assert_eq!(ivk.verify_balance(all_notes).unwrap(), 5 * PULSE_PER_TAKT);

    // Nullifier derivation requires SpendingKey (nk), which is absent from FVK/IVK.
    let nf1_a = alice.derive_nullifier(&cm1, 0);
    let nf1_b = alice.derive_nullifier(&cm1, 1);
    assert_ne!(nf1_a, nf1_b);
    assert_ne!(
        alice.derive_nullifier(&cm1, 0),
        bob.derive_nullifier(&cm1, 0)
    );
}

#[test]
fn test_shield_transfer_unshield_supply_conservation() {
    let initial_transparent = 100 * PULSE_PER_TAKT;
    let mut pool =
        ShieldedPool::with_transparent_supply(TESTNET_CHAIN_ID, initial_transparent).expect("pool");
    assert!(pool.supply().is_conserved());

    let alice = SpendingKey::from_seed([10u8; 32]).expect("alice");
    let bob = SpendingKey::from_seed([11u8; 32]).expect("bob");

    // 1. Shield 40 TAKT to Alice
    let note_a = Note::new(
        alice.owner_pk_hash(),
        40 * PULSE_PER_TAKT,
        [21u8; 32],
        b"shield".to_vec(),
    )
    .unwrap();
    let (pos_a, cm_a) = pool.shield(40 * PULSE_PER_TAKT, note_a.clone()).unwrap();
    assert_eq!(pos_a, 0);
    assert_eq!(pool.supply().transparent_supply_pulse, 60 * PULSE_PER_TAKT);
    assert_eq!(pool.supply().shielded_pool_pulse, 40 * PULSE_PER_TAKT);
    assert!(pool.supply().is_conserved());

    // 2. Transfer 40 TAKT from Alice -> 25 TAKT to Bob + 15 TAKT change to Alice
    let anchor = pool.current_root();
    let witness_a = pool.witness(pos_a).unwrap();
    let nf_a = alice.derive_nullifier(&cm_a, pos_a);

    let out_bob = Note::new(bob.owner_pk_hash(), 25 * PULSE_PER_TAKT, [22u8; 32], vec![]).unwrap();
    let out_change = Note::new(
        alice.owner_pk_hash(),
        15 * PULSE_PER_TAKT,
        [23u8; 32],
        vec![],
    )
    .unwrap();
    let out_cms = [
        out_bob.commitment().unwrap(),
        out_change.commitment().unwrap(),
    ];

    let spend_a = build_transfer_input(
        &alice,
        TESTNET_CHAIN_ID,
        note_a,
        witness_a,
        anchor,
        &[nf_a],
        &out_cms,
    )
    .unwrap();

    let created = pool
        .transfer_shielded(vec![spend_a], vec![out_bob.clone(), out_change])
        .unwrap();
    assert_eq!(created.len(), 2);
    assert_eq!(pool.supply().shielded_pool_pulse, 40 * PULSE_PER_TAKT);
    assert!(pool.supply().is_conserved());

    // 3. Bob unshields 25 TAKT back to transparent supply
    let (pos_bob, _) = created[0];
    let anchor2 = pool.current_root();
    let witness_bob = pool.witness(pos_bob).unwrap();
    let unshield_in = build_unshield_input(
        &bob,
        TESTNET_CHAIN_ID,
        out_bob,
        witness_bob,
        anchor2,
        25 * PULSE_PER_TAKT,
    )
    .unwrap();

    pool.unshield(unshield_in, 25 * PULSE_PER_TAKT).unwrap();
    assert_eq!(pool.supply().transparent_supply_pulse, 85 * PULSE_PER_TAKT);
    assert_eq!(pool.supply().shielded_pool_pulse, 15 * PULSE_PER_TAKT);
    assert!(pool.supply().is_conserved());
}

#[test]
fn test_reject_double_spend_and_duplicate_nullifier() {
    let mut pool =
        ShieldedPool::with_transparent_supply(TESTNET_CHAIN_ID, 50 * PULSE_PER_TAKT).expect("pool");
    let alice = SpendingKey::from_seed([20u8; 32]).expect("alice");
    let bob = SpendingKey::from_seed([21u8; 32]).expect("bob");

    let note = Note::new(
        alice.owner_pk_hash(),
        10 * PULSE_PER_TAKT,
        [31u8; 32],
        vec![],
    )
    .unwrap();
    let (pos, cm) = pool.shield(10 * PULSE_PER_TAKT, note.clone()).unwrap();
    let anchor = pool.current_root();
    let witness = pool.witness(pos).unwrap();
    let nf = alice.derive_nullifier(&cm, pos);

    // Duplicate nullifier in same transaction must fail.
    let out_dup = Note::new(bob.owner_pk_hash(), 20 * PULSE_PER_TAKT, [32u8; 32], vec![]).unwrap();
    let out_dup_cm = out_dup.commitment().unwrap();
    let in1 = build_transfer_input(
        &alice,
        TESTNET_CHAIN_ID,
        note.clone(),
        witness.clone(),
        anchor,
        &[nf, nf],
        &[out_dup_cm],
    )
    .unwrap();
    let err_dup = pool
        .transfer_shielded(vec![in1.clone(), in1], vec![out_dup])
        .unwrap_err();
    assert!(matches!(err_dup, ShieldError::DuplicateNullifierInTx(_)));

    // Valid spend succeeds once...
    let out = Note::new(bob.owner_pk_hash(), 10 * PULSE_PER_TAKT, [33u8; 32], vec![]).unwrap();
    let out_cm = out.commitment().unwrap();
    let valid_in = build_transfer_input(
        &alice,
        TESTNET_CHAIN_ID,
        note,
        witness,
        anchor,
        &[nf],
        &[out_cm],
    )
    .unwrap();
    pool.transfer_shielded(vec![valid_in.clone()], vec![out.clone()])
        .unwrap();

    // ...and replaying the same spend (double-spend) is rejected.
    let err_ds = pool
        .transfer_shielded(vec![valid_in], vec![out])
        .unwrap_err();
    assert!(matches!(err_ds, ShieldError::DoubleSpend(_)));
}

#[test]
fn test_reject_invalid_mldsa_spend_signature_and_wrong_pubkey() {
    let mut pool =
        ShieldedPool::with_transparent_supply(TESTNET_CHAIN_ID, 50 * PULSE_PER_TAKT).expect("pool");
    let alice = SpendingKey::from_seed([30u8; 32]).expect("alice");
    let attacker = SpendingKey::from_seed([31u8; 32]).expect("attacker");

    let note = Note::new(
        alice.owner_pk_hash(),
        10 * PULSE_PER_TAKT,
        [41u8; 32],
        vec![],
    )
    .unwrap();
    let (pos, cm) = pool.shield(10 * PULSE_PER_TAKT, note.clone()).unwrap();
    let anchor = pool.current_root();
    let witness = pool.witness(pos).unwrap();
    let nf = alice.derive_nullifier(&cm, pos);

    let out = Note::new(
        attacker.owner_pk_hash(),
        10 * PULSE_PER_TAKT,
        [42u8; 32],
        vec![],
    )
    .unwrap();
    let out_cm = out.commitment().unwrap();

    // 1. Tampered ML-DSA-65 signature
    let mut bad_sig_input = build_transfer_input(
        &alice,
        TESTNET_CHAIN_ID,
        note.clone(),
        witness.clone(),
        anchor,
        &[nf],
        &[out_cm],
    )
    .unwrap();
    bad_sig_input.spend_auth_sig[0] ^= 0xff;
    let err_sig = pool
        .transfer_shielded(vec![bad_sig_input], vec![out.clone()])
        .unwrap_err();
    assert!(matches!(err_sig, ShieldError::InvalidSpendSignature));

    // 2. Attacker signs with their own key but claims Alice's note
    let mut wrong_pk_input = build_transfer_input(
        &attacker,
        TESTNET_CHAIN_ID,
        note.clone(),
        witness.clone(),
        anchor,
        &[nf],
        &[out_cm],
    )
    .unwrap();
    wrong_pk_input.nullifier = nf;
    let err_pk = pool
        .transfer_shielded(vec![wrong_pk_input], vec![out.clone()])
        .unwrap_err();
    assert!(matches!(err_pk, ShieldError::PublicKeyMismatch));

    // 3. Attacker provides Alice's public key but signs with attacker's secret key
    let sighash = compute_transfer_sighash(TESTNET_CHAIN_ID, &anchor, &[nf], &[out_cm]);
    let forged_sig = attacker.authorize_spend(&sighash).unwrap();
    let mut forged_input = build_transfer_input(
        &alice,
        TESTNET_CHAIN_ID,
        note,
        witness,
        anchor,
        &[nf],
        &[out_cm],
    )
    .unwrap();
    forged_input.spend_auth_sig = forged_sig;
    let err_forged = pool
        .transfer_shielded(vec![forged_input], vec![out])
        .unwrap_err();
    assert!(matches!(err_forged, ShieldError::InvalidSpendSignature));
}

#[test]
fn test_reject_unbalanced_transfer_and_unauthorized_minting() {
    let mut pool =
        ShieldedPool::with_transparent_supply(TESTNET_CHAIN_ID, 20 * PULSE_PER_TAKT).expect("pool");
    let alice = SpendingKey::from_seed([40u8; 32]).expect("alice");
    let bob = SpendingKey::from_seed([41u8; 32]).expect("bob");

    // Cannot shield more than transparent supply (unauthorized minting).
    let over_note = Note::new(
        alice.owner_pk_hash(),
        25 * PULSE_PER_TAKT,
        [50u8; 32],
        vec![],
    )
    .unwrap();
    let err_mint = pool.shield(25 * PULSE_PER_TAKT, over_note).unwrap_err();
    assert!(matches!(
        err_mint,
        ShieldError::InsufficientTransparentSupply { .. }
    ));

    // Shield 10 TAKT validly.
    let note = Note::new(
        alice.owner_pk_hash(),
        10 * PULSE_PER_TAKT,
        [51u8; 32],
        vec![],
    )
    .unwrap();
    let (pos, cm) = pool.shield(10 * PULSE_PER_TAKT, note.clone()).unwrap();
    let anchor = pool.current_root();
    let witness = pool.witness(pos).unwrap();
    let nf = alice.derive_nullifier(&cm, pos);

    // Attempt to mint 11 TAKT out of a 10 TAKT input.
    let inflated_out =
        Note::new(bob.owner_pk_hash(), 11 * PULSE_PER_TAKT, [52u8; 32], vec![]).unwrap();
    let inflated_cm = inflated_out.commitment().unwrap();
    let inp = build_transfer_input(
        &alice,
        TESTNET_CHAIN_ID,
        note.clone(),
        witness.clone(),
        anchor,
        &[nf],
        &[inflated_cm],
    )
    .unwrap();
    let err_val = pool
        .transfer_shielded(vec![inp], vec![inflated_out])
        .unwrap_err();
    assert!(matches!(err_val, ShieldError::ValueMismatch { .. }));

    // Attempt to unshield 11 TAKT from a 10 TAKT note.
    let unshield_in = build_unshield_input(
        &alice,
        TESTNET_CHAIN_ID,
        note,
        witness,
        anchor,
        11 * PULSE_PER_TAKT,
    )
    .unwrap();
    let err_unshield = pool.unshield(unshield_in, 11 * PULSE_PER_TAKT).unwrap_err();
    assert!(matches!(err_unshield, ShieldError::ValueMismatch { .. }));
    assert!(pool.supply().is_conserved());
}

#[test]
fn test_incremental_merkle_tree_witness_updates_and_reorg_rollback() {
    let mut tree = IncrementalCommitmentTree::new();
    let mut witnesses: Vec<takt_shield::Witness> = Vec::new();

    for i in 0u64..12 {
        let cm = NoteCommitment([i as u8 + 1; 32]);
        let pos = tree.append(cm).unwrap();
        assert_eq!(pos, i);

        // Update all previously tracked witnesses incrementally.
        for w in &mut witnesses {
            w.update_with_append(cm, pos).unwrap();
        }
        witnesses.push(tree.witness(pos).unwrap());

        let root = tree.root();
        for (idx, w) in witnesses.iter().enumerate() {
            assert!(
                w.verify(&root),
                "incremental witness {idx} failed at len {}",
                i + 1
            );
            let fresh = tree.witness(idx as u64).unwrap();
            assert_eq!(w.auth_path, fresh.auth_path);
        }
    }

    // Now test pool-level checkpoint & reorg rollback.
    let mut pool = ShieldedPool::with_transparent_supply(SANDBOX_CHAIN_ID, 100 * PULSE_PER_TAKT)
        .expect("pool");
    let alice = SpendingKey::from_seed([60u8; 32]).expect("alice");
    let bob = SpendingKey::from_seed([61u8; 32]).expect("bob");

    let n1 = Note::new(
        alice.owner_pk_hash(),
        10 * PULSE_PER_TAKT,
        [61u8; 32],
        vec![],
    )
    .unwrap();
    let (pos1, cm1) = pool.shield(10 * PULSE_PER_TAKT, n1.clone()).unwrap();
    let cp_root = pool.current_root();
    let cp_supply = pool.supply();

    pool.checkpoint(100).unwrap();

    // Forked chain appends another shield and spends n1.
    let n2 = Note::new(bob.owner_pk_hash(), 5 * PULSE_PER_TAKT, [62u8; 32], vec![]).unwrap();
    pool.shield(5 * PULSE_PER_TAKT, n2).unwrap();
    let fork_anchor = pool.current_root();
    let fork_witness = pool.witness(pos1).unwrap();
    let nf1 = alice.derive_nullifier(&cm1, pos1);
    let out_fork = Note::new(bob.owner_pk_hash(), 10 * PULSE_PER_TAKT, [63u8; 32], vec![]).unwrap();
    let spend_fork = build_transfer_input(
        &alice,
        SANDBOX_CHAIN_ID,
        n1.clone(),
        fork_witness,
        fork_anchor,
        &[nf1],
        &[out_fork.commitment().unwrap()],
    )
    .unwrap();
    pool.transfer_shielded(vec![spend_fork], vec![out_fork])
        .unwrap();
    assert!(pool.nullifiers().contains(&nf1));

    // Chain reorgs back to height 100.
    pool.rollback_to(100).unwrap();
    assert_eq!(pool.current_root(), cp_root);
    assert_eq!(pool.supply(), cp_supply);
    assert_eq!(pool.tree().len(), 1);
    assert!(!pool.nullifiers().contains(&nf1));

    // n1 can now be spent cleanly on the canonical chain.
    let canon_witness = pool.witness(pos1).unwrap();
    assert!(canon_witness.verify(&cp_root));
    let unshield_canon = build_unshield_input(
        &alice,
        SANDBOX_CHAIN_ID,
        n1,
        canon_witness,
        cp_root,
        10 * PULSE_PER_TAKT,
    )
    .unwrap();
    pool.unshield(unshield_canon, 10 * PULSE_PER_TAKT).unwrap();
    assert_eq!(pool.supply().transparent_supply_pulse, 100 * PULSE_PER_TAKT);
    assert_eq!(pool.supply().shielded_pool_pulse, 0);
    assert!(pool.supply().is_conserved());
}

#[test]
fn test_confidential_commitment_backend_roundtrip_and_non_zk_disclosure() {
    // Confidentiality vs ZK honesty flags must never overclaim ZK range circuits.
    const {
        assert!(!TransparentPrototypeBackend::IS_ZERO_KNOWLEDGE);
        assert!(!ConfidentialCommitmentBackend::IS_ZERO_KNOWLEDGE);
        assert!(!ConfidentialCommitmentBackend::HAS_ZK_RANGE_CIRCUIT);
        assert!(ConfidentialCommitmentBackend::HIDES_PLAINTEXT_FROM_PUBLIC);
        assert!(ConfidentialCommitmentBackend::IS_POST_QUANTUM);
    }

    let alice = SpendingKey::from_seed([71u8; 32]).expect("alice");
    let bob = SpendingKey::from_seed([72u8; 32]).expect("bob");
    let bob_ivk = bob.full_viewing_key().incoming_viewing_key();
    let alice_ivk = alice.full_viewing_key().incoming_viewing_key();

    let note = Note::new(
        bob.owner_pk_hash(),
        15 * PULSE_PER_TAKT,
        [73u8; 32],
        b"invoice-confidential".to_vec(),
    )
    .unwrap();
    let blinding = [74u8; 32];
    let payload = ConfidentialCommitmentBackend::encrypt_note_with_nonce(
        &bob_ivk, &note, blinding, [75u8; 32],
    )
    .unwrap();

    // Only Bob's IVK can decrypt & verify commitment; Alice's IVK fails.
    let decrypted = ConfidentialCommitmentBackend::decrypt_note(&bob_ivk, &payload).unwrap();
    assert_eq!(decrypted, note);
    assert!(matches!(
        ConfidentialCommitmentBackend::decrypt_note(&alice_ivk, &payload),
        Err(ShieldError::DecryptionFailed)
    ));

    // Ciphertext tampering must fail MAC verification.
    let mut bad_payload = payload.clone();
    bad_payload.ciphertext[0] ^= 0xff;
    assert!(matches!(
        ConfidentialCommitmentBackend::decrypt_note(&bob_ivk, &bad_payload),
        Err(ShieldError::DecryptionFailed)
    ));

    // Envelope conservation check: matching sum passes, mismatched sum fails.
    let cm_out = note.commitment().unwrap();
    let in_open = [ConfidentialValueOpening {
        value_pulse: 15 * PULSE_PER_TAKT,
        vcm_blinding: [76u8; 32],
    }];
    let out_open = [ConfidentialValueOpening {
        value_pulse: 15 * PULSE_PER_TAKT,
        vcm_blinding: blinding,
    }];
    let env = ConfidentialCommitmentBackend::build_confidentiality_proof_envelope(
        b"ctx",
        &in_open,
        &out_open,
        &[cm_out],
    )
    .unwrap();
    let backend = ConfidentialCommitmentBackend;
    assert!(backend.verify_confidentiality_proof(b"ctx", &env));
    assert!(!backend.verify_confidentiality_proof(b"wrong-ctx", &env));

    let inflated = [ConfidentialValueOpening {
        value_pulse: 16 * PULSE_PER_TAKT,
        vcm_blinding: blinding,
    }];
    assert!(matches!(
        ConfidentialCommitmentBackend::build_confidentiality_proof_envelope(
            b"ctx",
            &in_open,
            &inflated,
            &[cm_out]
        ),
        Err(ShieldError::ValueMismatch { .. })
    ));

    // Also verify build_confidential_spend_input produces valid ML-DSA-65 spend auth sig.
    let mut tree = IncrementalCommitmentTree::new();
    let pos = tree.append(cm_out).unwrap();
    let witness = tree.witness(pos).unwrap();
    let nf = bob.derive_nullifier(&cm_out, pos);
    let spend = build_confidential_spend_input(
        &bob,
        SANDBOX_CHAIN_ID,
        note,
        blinding,
        witness,
        tree.root(),
        &[nf],
        &[cm_out],
        &[payload.value_commitment],
    )
    .unwrap();
    assert_eq!(spend.nullifier, nf);
    assert_eq!(spend.public_key.len(), bob.public_key().len());
}
