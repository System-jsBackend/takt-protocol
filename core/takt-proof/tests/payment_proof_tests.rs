use takt_core::constants::{BASE_TX_FEE_PULSE, MAINNET_CHAIN_ID, PULSE_PER_TAKT, TESTNET_CHAIN_ID};
use takt_core::core2::{ExperimentalStateRootV2, PaymentVerificationStage, TrustedRootSource};
use takt_core::crypto::{generate_keypair_from_seed, sign_message};
use takt_core::pow::hash_meets_difficulty;
use takt_core::state::{AccountState, BlockHeader, ChainState};
use takt_core::wire::{encode_transfer_binary, SignedTransaction, TxPayload};
use takt_proof::{
    derive_blinding, DisclosurePolicy, PaymentProof, PaymentProofInput, ProofError,
    SettlementPolicy, PROVENANCE_DISCLAIMER, QR_COMPACT_URI_PREFIX, QR_URI_PREFIX,
};
use takt_state_tree::{AccountDelta, TaktStateTree};

fn sample_anchor(
    height: u64,
    block_hash: [u8; 32],
    smt_root_v2: [u8; 32],
    state_root_v2: [u8; 32],
    source: TrustedRootSource,
) -> ExperimentalStateRootV2 {
    ExperimentalStateRootV2 {
        experimental: true,
        height,
        block_hash,
        smt_root_v2,
        state_root_v2,
        total_minted_pulse: 100 * PULSE_PER_TAKT,
        total_burned_pulse: 0,
        source,
    }
}

fn sample_input(
    sender: String,
    recipient: String,
    disclosure: DisclosurePolicy,
    smt_root_v2: [u8; 32],
    state_root_v2: [u8; 32],
) -> PaymentProofInput {
    let tx_id = [0x11u8; 32];
    let seed = [0x99u8; 32];
    let _ = smt_root_v2;
    PaymentProofInput {
        chain_id: TESTNET_CHAIN_ID,
        tx_id,
        sender_address: sender,
        recipient,
        amount_pulse: 25 * PULSE_PER_TAKT,
        block_height: 42,
        block_hash: [0x22u8; 32],
        tx_root: [0x33u8; 32],
        state_root_v2,
        memo: Some("Invoice #2026-0042".to_string()),
        timestamp: 1_797_400_000,
        sender_blinding: derive_blinding(&seed, b"sender", &tx_id),
        memo_blinding: derive_blinding(&seed, b"memo", &tx_id),
        timestamp_blinding: derive_blinding(&seed, b"timestamp", &tx_id),
        disclosure,
        account_proof: None,
    }
}

#[test]
fn create_and_verify_with_trusted_anchors_no_spending_key_needed() {
    let sender_kp = generate_keypair_from_seed([1u8; 32]).unwrap();
    let recipient_kp = generate_keypair_from_seed([2u8; 32]).unwrap();
    let smt_root = [0x44u8; 32];
    let state_root = [0x55u8; 32];

    let input = sample_input(
        sender_kp.address.clone(),
        recipient_kp.address.clone(),
        DisclosurePolicy::full(),
        smt_root,
        state_root,
    );

    let proof = PaymentProof::create(&input, &sender_kp.secret_key, &sender_kp.public_key).unwrap();

    assert_eq!(proof.provenance_disclaimer, PROVENANCE_DISCLAIMER);
    assert!(proof.experimental);

    // Verify against Checkpoint, VerifiedHeaderChain, and QuorumAttestation without secret key.
    for source in [
        TrustedRootSource::Checkpoint {
            height: 42,
            block_hash_hex: hex::encode([0x22u8; 32]),
        },
        TrustedRootSource::VerifiedHeaderChain {
            tip_height: 42,
            cumulative_work: "1024".to_string(),
        },
        TrustedRootSource::QuorumAttestation { signers: 5 },
    ] {
        let anchor = sample_anchor(42, [0x22u8; 32], smt_root, state_root, source);
        let verdict = proof
            .verify_with_trusted_anchor(TESTNET_CHAIN_ID, Some(&recipient_kp.address), &anchor)
            .unwrap();
        assert!(verdict.valid);
        assert!(verdict.trusted_root_used);
        assert!(verdict.experimental);
    }

    // Without anchor, signature still verifies but trusted_root_used is false with warning.
    let unanchored = proof
        .verify(TESTNET_CHAIN_ID, Some(&recipient_kp.address), None)
        .unwrap();
    assert!(unanchored.valid);
    assert!(!unanchored.trusted_root_used);
    assert!(unanchored.warnings.len() >= 2);
}

#[test]
fn selective_disclosure_redaction_preserves_signature() {
    let sender_kp = generate_keypair_from_seed([3u8; 32]).unwrap();
    let recipient_kp = generate_keypair_from_seed([4u8; 32]).unwrap();
    let smt_root = [0x44u8; 32];
    let state_root = [0x55u8; 32];

    let input = sample_input(
        sender_kp.address.clone(),
        recipient_kp.address.clone(),
        DisclosurePolicy::full(),
        smt_root,
        state_root,
    );
    let full_proof =
        PaymentProof::create(&input, &sender_kp.secret_key, &sender_kp.public_key).unwrap();

    // Holder redacts sender & memo while keeping timestamp, WITHOUT needing spending key.
    let partial = full_proof
        .redact(DisclosurePolicy::new(false, false, true))
        .unwrap();
    assert!(partial.sender_address.is_none());
    assert!(partial.sender_blinding.is_none());
    assert!(partial.memo.is_none());
    assert!(partial.memo_blinding.is_none());
    assert_eq!(partial.timestamp, Some(1_797_400_000));

    let anchor = sample_anchor(
        42,
        [0x22u8; 32],
        smt_root,
        state_root,
        TrustedRootSource::Checkpoint {
            height: 42,
            block_hash_hex: hex::encode([0x22u8; 32]),
        },
    );
    assert!(
        partial
            .verify_with_trusted_anchor(TESTNET_CHAIN_ID, Some(&recipient_kp.address), &anchor)
            .unwrap()
            .valid
    );

    // Minimal disclosure redacts all three optional fields.
    let minimal = full_proof.redact(DisclosurePolicy::minimal()).unwrap();
    assert!(minimal.sender_address.is_none());
    assert!(minimal.memo.is_none());
    assert!(minimal.timestamp.is_none());
    assert!(
        minimal
            .verify_with_trusted_anchor(TESTNET_CHAIN_ID, Some(&recipient_kp.address), &anchor)
            .unwrap()
            .valid
    );

    // Cannot un-redact a field once redacted.
    let err = minimal.redact(DisclosurePolicy::full()).unwrap_err();
    assert_eq!(err, ProofError::InvalidField("sender_address"));

    // Tampering with disclosed memo fails commitment verification.
    let mut tampered_memo = full_proof.clone();
    tampered_memo.memo = Some("Invoice #9999".to_string());
    assert_eq!(
        tampered_memo
            .verify(TESTNET_CHAIN_ID, None, None)
            .unwrap_err(),
        ProofError::CommitmentMismatch("memo")
    );
}

#[test]
fn json_and_qr_export_import_roundtrip() {
    let sender_kp = generate_keypair_from_seed([5u8; 32]).unwrap();
    let recipient_kp = generate_keypair_from_seed([6u8; 32]).unwrap();
    let input = sample_input(
        sender_kp.address.clone(),
        recipient_kp.address.clone(),
        DisclosurePolicy::new(false, true, true),
        [0x44u8; 32],
        [0x55u8; 32],
    );
    let proof = PaymentProof::create(&input, &sender_kp.secret_key, &sender_kp.public_key).unwrap();

    // JSON roundtrip
    let json = proof.to_json().unwrap();
    let from_json = PaymentProof::from_json(&json).unwrap();
    assert_eq!(proof, from_json);
    assert!(
        from_json
            .verify(TESTNET_CHAIN_ID, None, None)
            .unwrap()
            .valid
    );

    // Full QR URI roundtrip (taktproof1:...)
    let qr_uri = proof.to_qr_uri().unwrap();
    assert!(qr_uri.starts_with(QR_URI_PREFIX));
    let from_uri = PaymentProof::from_qr_uri(&qr_uri).unwrap();
    assert_eq!(proof, from_uri);

    // Compact QR URI roundtrip (taktproof1c:...)
    let compact_uri = proof.to_compact_qr_uri().unwrap();
    assert!(compact_uri.starts_with(QR_COMPACT_URI_PREFIX));
    let compact = PaymentProof::from_compact_qr_uri(&compact_uri).unwrap();
    assert_eq!(compact.tx_id, proof.tx_id);
    assert_eq!(
        compact.proof_digest_hex,
        hex::encode(proof.proof_digest_sha3_256().unwrap())
    );

    // Single QR ASCII & modules rendering via `qrcode`
    let ascii = proof.to_qr_ascii().unwrap();
    assert!(!ascii.trim().is_empty());
    let modules = proof.to_qr_modules().unwrap();
    assert!(!modules.is_empty());
    assert_eq!(modules.len(), modules[0].len());

    // Multi-part lossless QR URI & ASCII rendering
    let parts = proof.to_qr_uri_parts(1000).unwrap();
    assert!(parts.len() > 1);
    let reconstructed = PaymentProof::from_qr_uri_parts(&parts).unwrap();
    assert_eq!(proof, reconstructed);
    let ascii_parts = proof.to_qr_ascii_parts(1000).unwrap();
    assert_eq!(ascii_parts.len(), parts.len());
}

#[test]
fn rejects_fake_altered_wrong_network_wrong_recipient_and_untrusted_rpc() {
    let sender_kp = generate_keypair_from_seed([7u8; 32]).unwrap();
    let recipient_kp = generate_keypair_from_seed([8u8; 32]).unwrap();
    let other_kp = generate_keypair_from_seed([9u8; 32]).unwrap();
    let smt_root = [0x44u8; 32];
    let state_root = [0x55u8; 32];

    let input = sample_input(
        sender_kp.address.clone(),
        recipient_kp.address.clone(),
        DisclosurePolicy::full(),
        smt_root,
        state_root,
    );
    let proof = PaymentProof::create(&input, &sender_kp.secret_key, &sender_kp.public_key).unwrap();

    // 1. Mutated amount_pulse
    let mut bad_amount = proof.clone();
    bad_amount.amount_pulse += 1;
    assert_eq!(
        bad_amount.verify(TESTNET_CHAIN_ID, None, None).unwrap_err(),
        ProofError::InvalidSignature
    );

    // 2. Mutated recipient (both signature failure and explicit recipient check)
    let mut bad_recipient = proof.clone();
    bad_recipient.recipient = other_kp.address.clone();
    assert_eq!(
        bad_recipient
            .verify(TESTNET_CHAIN_ID, None, None)
            .unwrap_err(),
        ProofError::InvalidSignature
    );
    assert_eq!(
        proof
            .verify(TESTNET_CHAIN_ID, Some(&other_kp.address), None)
            .unwrap_err(),
        ProofError::RecipientMismatch {
            expected: other_kp.address.clone(),
            actual: recipient_kp.address.clone(),
        }
    );

    // 3. Wrong network (chain_id)
    assert_eq!(
        proof.verify(MAINNET_CHAIN_ID, None, None).unwrap_err(),
        ProofError::NetworkMismatch {
            expected: MAINNET_CHAIN_ID,
            actual: TESTNET_CHAIN_ID,
        }
    );

    // 4. Mutated tx_id
    let mut bad_tx = proof.clone();
    bad_tx.tx_id = hex::encode([0xAAu8; 32]);
    assert_eq!(
        bad_tx.verify(TESTNET_CHAIN_ID, None, None).unwrap_err(),
        ProofError::InvalidSignature
    );

    // 5. Mutated signature
    let mut bad_sig = proof.clone();
    let mut sig_bytes = hex::decode(&bad_sig.signature_hex).unwrap();
    sig_bytes[0] ^= 0xFF;
    bad_sig.signature_hex = hex::encode(sig_bytes);
    assert_eq!(
        bad_sig.verify(TESTNET_CHAIN_ID, None, None).unwrap_err(),
        ProofError::InvalidSignature
    );

    // 6. UntrustedRpc anchor must be rejected
    let untrusted_anchor = sample_anchor(
        42,
        [0x22u8; 32],
        smt_root,
        state_root,
        TrustedRootSource::UntrustedRpc,
    );
    assert_eq!(
        proof
            .verify_with_trusted_anchor(TESTNET_CHAIN_ID, None, &untrusted_anchor)
            .unwrap_err(),
        ProofError::UntrustedRootSource
    );

    // 7. Mismatched anchor root must be rejected
    let wrong_anchor = sample_anchor(
        42,
        [0x22u8; 32],
        smt_root,
        [0x99u8; 32],
        TrustedRootSource::Checkpoint {
            height: 42,
            block_hash_hex: hex::encode([0x22u8; 32]),
        },
    );
    assert_eq!(
        proof
            .verify_with_trusted_anchor(TESTNET_CHAIN_ID, None, &wrong_anchor)
            .unwrap_err(),
        ProofError::RootAnchorMismatch
    );

    // 8. Missing provenance disclaimer must be rejected
    let mut no_disclaimer = proof.clone();
    no_disclaimer.provenance_disclaimer = String::new();
    assert_eq!(
        no_disclaimer
            .verify(TESTNET_CHAIN_ID, None, None)
            .unwrap_err(),
        ProofError::InvalidField("provenance_disclaimer")
    );
}

#[test]
fn verifies_attached_state_tree_account_proof_against_trusted_anchor() {
    let sender_kp = generate_keypair_from_seed([10u8; 32]).unwrap();
    let recipient_kp = generate_keypair_from_seed([11u8; 32]).unwrap();

    let block_hash = [0x77u8; 32];
    let total_minted = 500 * PULSE_PER_TAKT;
    let total_burned = 0u128;

    let mut tree = TaktStateTree::new(41, hex::encode([0x66u8; 32]), 0, 0);
    let acct_state = AccountState {
        balance_pulse: 25 * PULSE_PER_TAKT,
        nonce: 1,
    };

    tree.apply_block_delta(
        42,
        hex::encode(block_hash),
        &[AccountDelta {
            address: &recipient_kp.address,
            previous: None,
            updated: Some(acct_state.clone()),
        }],
        &[],
        total_minted,
        total_burned,
    )
    .unwrap();

    let smt_root_v2 = tree.smt_root();
    let state_root_v2 = tree.state_root_v2();
    let acct_proof = tree
        .get_account_proof(&recipient_kp.address, Some(&acct_state))
        .unwrap();

    let mut input = sample_input(
        sender_kp.address.clone(),
        recipient_kp.address.clone(),
        DisclosurePolicy::minimal(),
        smt_root_v2,
        state_root_v2,
    );
    input.block_hash = block_hash;
    input.account_proof = Some(acct_proof);

    let proof = PaymentProof::create(&input, &sender_kp.secret_key, &sender_kp.public_key).unwrap();

    let anchor = ExperimentalStateRootV2 {
        experimental: true,
        height: 42,
        block_hash,
        smt_root_v2,
        state_root_v2,
        total_minted_pulse: total_minted,
        total_burned_pulse: total_burned,
        source: TrustedRootSource::Checkpoint {
            height: 42,
            block_hash_hex: hex::encode(block_hash),
        },
    };

    let verdict = proof
        .verify_with_trusted_anchor(TESTNET_CHAIN_ID, Some(&recipient_kp.address), &anchor)
        .unwrap();
    assert!(verdict.valid);
    assert!(verdict.trusted_root_used);

    // Tampering with attached account_proof balance must fail verification.
    let mut bad_ap = proof.clone();
    bad_ap.account_proof.as_mut().unwrap().balance_pulse = (999 * PULSE_PER_TAKT).to_string();
    assert!(matches!(
        bad_ap.verify_with_trusted_anchor(TESTNET_CHAIN_ID, None, &anchor),
        Err(ProofError::StateTree(_))
    ));
}

fn mine_test_header(mut hdr: BlockHeader) -> BlockHeader {
    hdr.difficulty = 4;
    while !hash_meets_difficulty(&hdr.pow_hash(), hdr.difficulty) {
        hdr.nonce += 1;
    }
    hdr
}

fn decode_hex32(hex_str: &str) -> [u8; 32] {
    let b = hex::decode(hex_str).unwrap();
    b.try_into().unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_signed_transfer(
    chain_id: u64,
    nonce: u64,
    sender: &str,
    recipient: &str,
    amount_pulse: u128,
    fee_pulse: u128,
    pubkey: &[u8],
    secret_key: &[u8],
) -> SignedTransaction {
    let preimage =
        encode_transfer_binary(chain_id, nonce, sender, recipient, amount_pulse, fee_pulse)
            .unwrap();
    let sig = sign_message(&preimage, secret_key).unwrap();
    SignedTransaction {
        chain_id,
        nonce,
        payload: TxPayload::Transfer {
            sender: sender.to_string(),
            recipient: recipient.to_string(),
            amount_pulse: amount_pulse.to_string(),
            fee_pulse: fee_pulse.to_string(),
        },
        public_key_hex: hex::encode(pubkey),
        signature_hex: hex::encode(sig),
    }
}

#[test]
fn verify_with_tx_inclusion_10_scenarios() {
    let miner = generate_keypair_from_seed([21u8; 32]).unwrap();
    let sender = generate_keypair_from_seed([22u8; 32]).unwrap();
    let recipient = generate_keypair_from_seed([23u8; 32]).unwrap();
    let decoy = generate_keypair_from_seed([24u8; 32]).unwrap();

    let amount = 5 * PULSE_PER_TAKT;
    let tx: SignedTransaction = make_signed_transfer(
        TESTNET_CHAIN_ID,
        0,
        &sender.address,
        &recipient.address,
        amount,
        BASE_TX_FEE_PULSE,
        &sender.public_key,
        &sender.secret_key,
    );
    let tx_id = tx.tx_hash().unwrap();
    let block_txs = vec![tx.clone()];
    let tx_root_hex = ChainState::compute_tx_root(&block_txs).unwrap();
    let tx_root = decode_hex32(&tx_root_hex);

    let mut tree = TaktStateTree::new(0, "00".repeat(32), 0, 0);
    tree.apply_block_delta(
        1,
        "11".repeat(32),
        &[AccountDelta {
            address: &recipient.address,
            previous: None,
            updated: Some(AccountState {
                balance_pulse: amount,
                nonce: 0,
            }),
        }],
        &[],
        16 * PULSE_PER_TAKT,
        0,
    )
    .unwrap();
    let smt_root = tree.smt_root();
    let state_root_v2 = tree.state_root_v2();

    let h0 = mine_test_header(BlockHeader {
        height: 0,
        chain_id: TESTNET_CHAIN_ID,
        prev_hash: "00".repeat(32),
        tx_root: "00".repeat(32),
        state_root: "aa".repeat(32),
        timestamp: 1_700_000_000,
        difficulty: 4,
        nonce: 0,
        miner_address: miner.address.clone(),
        reward_pulse: (8 * PULSE_PER_TAKT).to_string(),
        burned_pulse: "0".to_string(),
    });
    let h1 = mine_test_header(BlockHeader {
        height: 1,
        chain_id: TESTNET_CHAIN_ID,
        prev_hash: h0.block_hash_hex(),
        tx_root: tx_root_hex.clone(),
        state_root: hex::encode(state_root_v2),
        timestamp: 1_700_000_020,
        difficulty: 4,
        nonce: 0,
        miner_address: miner.address.clone(),
        reward_pulse: (8 * PULSE_PER_TAKT).to_string(),
        burned_pulse: "0".to_string(),
    });
    let h2 = mine_test_header(BlockHeader {
        height: 2,
        chain_id: TESTNET_CHAIN_ID,
        prev_hash: h1.block_hash_hex(),
        tx_root: ChainState::compute_tx_root(&[]).unwrap(),
        state_root: hex::encode(state_root_v2),
        timestamp: 1_700_000_040,
        difficulty: 4,
        nonce: 0,
        miner_address: miner.address.clone(),
        reward_pulse: (8 * PULSE_PER_TAKT).to_string(),
        burned_pulse: "0".to_string(),
    });

    let input = PaymentProofInput {
        chain_id: TESTNET_CHAIN_ID,
        tx_id,
        sender_address: sender.address.clone(),
        recipient: recipient.address.clone(),
        amount_pulse: amount,
        block_height: 1,
        block_hash: h1.block_hash(),
        tx_root,
        state_root_v2,
        memo: Some("order-100".to_string()),
        timestamp: 1_700_000_020,
        sender_blinding: derive_blinding(&[1u8; 32], b"s", &tx_id),
        memo_blinding: derive_blinding(&[1u8; 32], b"m", &tx_id),
        timestamp_blinding: derive_blinding(&[1u8; 32], b"t", &tx_id),
        disclosure: DisclosurePolicy::full(),
        account_proof: None,
    };
    let proof = PaymentProof::create(&input, &sender.secret_key, &sender.public_key).unwrap();
    let trusted_anchor = sample_anchor(
        1,
        h1.block_hash(),
        smt_root,
        state_root_v2,
        TrustedRootSource::Checkpoint {
            height: 1,
            block_hash_hex: h1.block_hash_hex(),
        },
    );

    // 1. Valid payment with canonical window + 2 confirmations -> SettlementVerified
    let rep_ok = proof
        .verify_with_tx_inclusion_policy(
            TESTNET_CHAIN_ID,
            Some(&recipient.address),
            &tx,
            &block_txs,
            &h1,
            &[h0.clone(), h1.clone(), h2.clone()],
            Some(&trusted_anchor),
            SettlementPolicy {
                min_confirmations: 2,
                require_canonical_tip: true,
            },
        )
        .unwrap();
    assert!(rep_ok.signature_valid);
    assert!(rep_ok.inclusion_verified);
    assert!(rep_ok.settlement_verified);
    assert_eq!(rep_ok.confirmations, 2);
    assert_eq!(rep_ok.stage, PaymentVerificationStage::SettlementVerified);

    // 2. Wrong transaction ID
    let mut bad_txid = proof.clone();
    bad_txid.tx_id = hex::encode([0xfe; 32]);
    assert!(matches!(
        bad_txid.verify_with_tx_inclusion(
            TESTNET_CHAIN_ID,
            None,
            &tx,
            &block_txs,
            &h1,
            Some(&trusted_anchor)
        ),
        Err(ProofError::InvalidSignature)
    ));
    let other_tx = make_signed_transfer(
        TESTNET_CHAIN_ID,
        1,
        &sender.address,
        &recipient.address,
        amount,
        BASE_TX_FEE_PULSE,
        &sender.public_key,
        &sender.secret_key,
    );
    assert_eq!(
        proof
            .verify_with_tx_inclusion(
                TESTNET_CHAIN_ID,
                None,
                &other_tx,
                &block_txs,
                &h1,
                Some(&trusted_anchor)
            )
            .unwrap_err(),
        ProofError::InvalidField("tx_id")
    );

    // 3. Wrong amount
    assert_eq!(
        proof
            .verify_with_tx_inclusion(
                TESTNET_CHAIN_ID,
                None,
                &tx,
                &block_txs,
                &h1,
                Some(&trusted_anchor)
            )
            .map(|r| r.settlement_verified),
        Ok(true)
    );
    let mut wrong_amt_tx = tx.clone();
    if let takt_core::wire::TxPayload::Transfer {
        ref mut amount_pulse,
        ..
    } = wrong_amt_tx.payload
    {
        *amount_pulse = (amount + 1).to_string();
    }
    assert!(matches!(
        proof.verify_with_tx_inclusion(
            TESTNET_CHAIN_ID,
            None,
            &wrong_amt_tx,
            &block_txs,
            &h1,
            Some(&trusted_anchor)
        ),
        Err(ProofError::InvalidField("tx_id"))
    ));

    // 4. Wrong recipient
    assert!(matches!(
        proof.verify_with_tx_inclusion(
            TESTNET_CHAIN_ID,
            Some(&decoy.address),
            &tx,
            &block_txs,
            &h1,
            Some(&trusted_anchor),
        ),
        Err(ProofError::RecipientMismatch { .. })
    ));

    // 5. Wrong tx_root
    let mut bad_hdr_txroot = h1.clone();
    bad_hdr_txroot.tx_root = "22".repeat(32);
    assert_eq!(
        proof
            .verify_with_tx_inclusion(
                TESTNET_CHAIN_ID,
                None,
                &tx,
                &block_txs,
                &bad_hdr_txroot,
                Some(&trusted_anchor)
            )
            .unwrap_err(),
        ProofError::InvalidField("tx_root")
    );

    // 6. Wrong block header (tampered PoW / block_hash mismatch)
    let mut bad_hdr = h1.clone();
    bad_hdr.nonce += 1;
    assert_eq!(
        proof
            .verify_with_tx_inclusion(
                TESTNET_CHAIN_ID,
                None,
                &tx,
                &block_txs,
                &bad_hdr,
                Some(&trusted_anchor)
            )
            .unwrap_err(),
        ProofError::RootAnchorMismatch
    );

    // 7. Untrusted checkpoint
    let untrusted_anchor = sample_anchor(
        1,
        h1.block_hash(),
        smt_root,
        state_root_v2,
        TrustedRootSource::UntrustedRpc,
    );
    assert_eq!(
        proof
            .verify_with_tx_inclusion(
                TESTNET_CHAIN_ID,
                None,
                &tx,
                &block_txs,
                &h1,
                Some(&untrusted_anchor)
            )
            .unwrap_err(),
        ProofError::UntrustedRootSource
    );

    // 8. Transaction removed from block (reorged/omitted)
    assert_eq!(
        proof
            .verify_with_tx_inclusion(TESTNET_CHAIN_ID, None, &tx, &[], &h1, Some(&trusted_anchor))
            .unwrap_err(),
        ProofError::InvalidField("tx_inclusion")
    );

    // 9. Insufficient confirmation depth (1 confirmation < min_confirmations 3 -> NOT SettlementVerified)
    let rep_shallow = proof
        .verify_with_tx_inclusion_policy(
            TESTNET_CHAIN_ID,
            Some(&recipient.address),
            &tx,
            &block_txs,
            &h1,
            &[h0.clone(), h1.clone()],
            Some(&trusted_anchor),
            SettlementPolicy {
                min_confirmations: 3,
                require_canonical_tip: true,
            },
        )
        .unwrap();
    assert!(rep_shallow.signature_valid);
    assert!(rep_shallow.inclusion_verified);
    assert!(!rep_shallow.settlement_verified);
    assert_eq!(rep_shallow.confirmations, 1);
    assert_eq!(
        rep_shallow.stage,
        PaymentVerificationStage::InclusionVerified
    );

    // 10. Wrong chain_id
    assert!(matches!(
        proof.verify_with_tx_inclusion(
            MAINNET_CHAIN_ID,
            None,
            &tx,
            &block_txs,
            &h1,
            Some(&trusted_anchor)
        ),
        Err(ProofError::NetworkMismatch { .. })
    ));
}
