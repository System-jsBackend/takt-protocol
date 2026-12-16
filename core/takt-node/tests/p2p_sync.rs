use std::net::SocketAddr;
use takt_core::{
    encode_transfer_binary, generate_keypair_from_seed, sign_message, SignedTransaction, TxPayload,
    BASE_TX_FEE_PULSE, TESTNET_CHAIN_ID,
};
use takt_node::p2p::{run_bootnode_connector, run_p2p_listener};
use takt_node::NodeShared;
use tokio::net::TcpListener;
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn test_two_node_p2p_sync_and_tx_propagation() {
    let dir1 = std::env::temp_dir().join(format!("takt-test-n1-{}", std::process::id()));
    let dir2 = std::env::temp_dir().join(format!("takt-test-n2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);

    let seed_hex = "07".repeat(32);
    let node1 = NodeShared::new(
        dir1.to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        true,
        true,
    )
    .unwrap();
    let node2 = NodeShared::new(
        dir2.to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        false,
        false,
    )
    .unwrap();

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2p1: SocketAddr = l1.local_addr().unwrap();
    tokio::spawn(run_p2p_listener(l1, node1.clone()));

    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(run_p2p_listener(l2, node2.clone()));
    tokio::spawn(run_bootnode_connector(
        vec![p2p1.to_string()],
        node2.clone(),
    ));

    // Wait briefly for Hello + genesis sync
    for _ in 0..30 {
        let info2 = node2.chain_info().await;
        if info2["hasGenesis"] == true {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    // Submit a real ML-DSA-65 transfer on Node 1 and mine 2 more blocks
    let kp1 = node1.miner_keypair.clone();
    let kp_rec = generate_keypair_from_seed([0x55u8; 32]).unwrap();
    let preimage = encode_transfer_binary(
        TESTNET_CHAIN_ID,
        0,
        &kp1.address,
        &kp_rec.address,
        3_000_000_000_000,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&preimage, &kp1.secret_key).unwrap();
    node1
        .submit_tx(
            SignedTransaction {
                chain_id: TESTNET_CHAIN_ID,
                nonce: 0,
                payload: TxPayload::Transfer {
                    sender: kp1.address.clone(),
                    recipient: kp_rec.address.clone(),
                    amount_pulse: "3000000000000".into(),
                    fee_pulse: BASE_TX_FEE_PULSE.to_string(),
                },
                public_key_hex: hex::encode(kp1.public_key),
                signature_hex: hex::encode(sig),
            },
            true,
        )
        .await
        .unwrap();

    node1.mine_one_block_sync().await.unwrap();
    node1.mine_one_block_sync().await.unwrap();

    for _ in 0..40 {
        let i2 = node2.chain_info().await;
        if i2["height"].as_u64() == Some(2) {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    let i1 = node1.chain_info().await;
    let i2 = node2.chain_info().await;
    assert_eq!(i2["height"], i1["height"]);
    assert_eq!(i2["tipHash"], i1["tipHash"]);
    assert_eq!(
        node2.chain.lock().await.state.get_balance(&kp_rec.address),
        3_000_000_000_000
    );

    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}
