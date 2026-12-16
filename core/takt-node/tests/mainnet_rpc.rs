use serde_json::json;
use takt_core::{
    encode_transfer_binary, generate_keypair_from_seed, sign_message, SignedTransaction, TxPayload,
    BASE_TX_FEE_PULSE, MAINNET_CHAIN_ID,
};
use takt_node::rpc::dispatch_method;
use takt_node::NodeShared;

#[tokio::test]
async fn test_mainnet_faucet_disabled_and_new_rpc_methods() {
    let dir = std::env::temp_dir().join(format!("takt-mainnet-rpc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let seed_hex = "0a".repeat(32);
    let node = NodeShared::new(
        dir.to_str().unwrap(),
        MAINNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        true,
        true,
    )
    .unwrap();

    let rec = generate_keypair_from_seed([0x22u8; 32]).unwrap();

    // 1. Faucet must be permanently disabled on Mainnet (chain_id = 71400)
    let faucet_err = dispatch_method(
        &node,
        "takt_faucet",
        json!({ "address": rec.address, "amountPulse": "1000000000000" }),
    )
    .await
    .unwrap_err();
    assert!(
        faucet_err.contains("Mainnet"),
        "expected mainnet faucet error, got: {faucet_err}"
    );

    // 2. Submit a signed ML-DSA-65 transfer on Mainnet and verify takt_getTx (mempool -> confirmed)
    let kp = node.miner_keypair.clone();
    let preimage = encode_transfer_binary(
        MAINNET_CHAIN_ID,
        0,
        &kp.address,
        &rec.address,
        2_000_000_000_000,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&preimage, &kp.secret_key).unwrap();
    let tx_hash = node
        .submit_tx(
            SignedTransaction {
                chain_id: MAINNET_CHAIN_ID,
                nonce: 0,
                payload: TxPayload::Transfer {
                    sender: kp.address.clone(),
                    recipient: rec.address.clone(),
                    amount_pulse: "2000000000000".into(),
                    fee_pulse: BASE_TX_FEE_PULSE.to_string(),
                },
                public_key_hex: hex::encode(kp.public_key),
                signature_hex: hex::encode(sig),
            },
            false,
        )
        .await
        .unwrap();

    let mempool_tx = dispatch_method(&node, "takt_getTx", json!({ "txHash": tx_hash }))
        .await
        .unwrap();
    assert_eq!(mempool_tx["found"], true);
    assert_eq!(mempool_tx["confirmed"], false);

    node.mine_one_block_sync().await.unwrap();

    let conf_tx = dispatch_method(&node, "takt_getTx", json!({ "txHash": tx_hash }))
        .await
        .unwrap();
    assert_eq!(conf_tx["found"], true);
    assert_eq!(conf_tx["confirmed"], true);
    assert_eq!(conf_tx["blockHeight"], 1);
    assert_eq!(conf_tx["confirmations"], 1);

    // 3. takt_listAddressTxs returns incoming & outgoing items with correct direction
    let rec_txs = dispatch_method(
        &node,
        "takt_listAddressTxs",
        json!({ "address": rec.address, "limit": 10 }),
    )
    .await
    .unwrap();
    assert_eq!(rec_txs["txs"].as_array().unwrap().len(), 1);
    assert_eq!(rec_txs["txs"][0]["direction"], "in");

    // 4. takt_verifyMessage validates ML-DSA-65 auth messages
    let auth_msg = b"TAKT_DEX_CANCEL_SELL_V1:42:1765584000";
    let auth_sig = sign_message(auth_msg, &rec.secret_key).unwrap();
    let verified = dispatch_method(
        &node,
        "takt_verifyMessage",
        json!({
            "address": rec.address,
            "messageHex": hex::encode(auth_msg),
            "publicKeyHex": hex::encode(rec.public_key),
            "signatureHex": hex::encode(auth_sig),
        }),
    )
    .await
    .unwrap();
    assert_eq!(verified["valid"], true);

    let wrong = dispatch_method(
        &node,
        "takt_verifyMessage",
        json!({
            "address": kp.address,
            "messageHex": hex::encode(auth_msg),
            "publicKeyHex": hex::encode(rec.public_key),
            "signatureHex": hex::encode(auth_sig),
        }),
    )
    .await
    .unwrap();
    assert_eq!(wrong["valid"], false);

    let _ = std::fs::remove_dir_all(&dir);
}
