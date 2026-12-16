use std::net::SocketAddr;
use takt_core::{
    encode_transfer_binary, generate_keypair_from_seed, sign_message, SignedTransaction, TxPayload,
    BASE_TX_FEE_PULSE, TESTNET_CHAIN_ID,
};
use takt_node::p2p::{run_bootnode_connector, run_p2p_listener};
use takt_node::NodeShared;
use tokio::net::TcpListener;
use tokio::time::{sleep, Duration};

/// 3 dugumlu hat (1 <- 2 <- 3): islem ve blok iki atlama boyunca yayilmali.
/// Bu test, P2P katmaninda "star" topoloji zorunlulugu olmadigini kanitlar.
#[tokio::test]
async fn test_two_hop_tx_and_block_gossip() {
    let base = std::env::temp_dir();
    let dirs: Vec<_> = (1..=3)
        .map(|i| base.join(format!("takt-gossip-{}-{i}", std::process::id())))
        .collect();
    for d in &dirs {
        let _ = std::fs::remove_dir_all(d);
    }

    let seed_hex = "0d".repeat(32);
    let node1 = NodeShared::new(
        dirs[0].to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        true,
        false,
    )
    .unwrap();
    let node2 = NodeShared::new(
        dirs[1].to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        false,
        false,
    )
    .unwrap();
    let node3 = NodeShared::new(
        dirs[2].to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        false,
        false,
    )
    .unwrap();

    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p1: SocketAddr = l1.local_addr().unwrap();
    tokio::spawn(run_p2p_listener(l1, node1.clone()));

    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2: SocketAddr = l2.local_addr().unwrap();
    tokio::spawn(run_p2p_listener(l2, node2.clone()));
    tokio::spawn(run_bootnode_connector(vec![p1.to_string()], node2.clone()));

    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(run_p2p_listener(l3, node3.clone()));
    tokio::spawn(run_bootnode_connector(vec![p2.to_string()], node3.clone()));

    // Genesis iki atlamada node3'e ulasmali (periyodik senkron 10 sn'de bir devreye girer).
    for _ in 0..150 {
        if node3.chain_info().await["hasGenesis"] == true {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        node3.chain_info().await["hasGenesis"],
        true,
        "node3 genesis sync failed"
    );

    // node1'de imzali transfer olustur; node3'un mempool'unda gorunmeli (node1 -> node2 -> node3).
    let kp = node1.miner_keypair.clone();
    let recipient = generate_keypair_from_seed([0x77u8; 32]).unwrap();
    let preimage = encode_transfer_binary(
        TESTNET_CHAIN_ID,
        0,
        &kp.address,
        &recipient.address,
        1_000_000_000_000,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&preimage, &kp.secret_key).unwrap();
    let tx = SignedTransaction {
        chain_id: TESTNET_CHAIN_ID,
        nonce: 0,
        payload: TxPayload::Transfer {
            sender: kp.address.clone(),
            recipient: recipient.address.clone(),
            amount_pulse: "1000000000000".into(),
            fee_pulse: BASE_TX_FEE_PULSE.to_string(),
        },
        public_key_hex: hex::encode(kp.public_key),
        signature_hex: hex::encode(sig),
    };
    let tx_hash = node1.submit_tx(tx, true).await.unwrap();

    let mut propagated = false;
    for _ in 0..80 {
        let found = {
            let mp = node3.mempool.lock().await;
            mp.iter()
                .any(|t| t.tx_hash().ok().map(hex::encode).as_deref() == Some(tx_hash.as_str()))
        };
        if found {
            propagated = true;
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(propagated, "transaction did not propagate two hops");

    // node1 madencilik yapsin; blok node3'e iki atlamada ulasmali ve transfer uygulanmis olmali.
    node1.mine_one_block_sync().await.unwrap();
    let mut synced = false;
    for _ in 0..120 {
        if node3.chain_info().await["height"].as_u64() == Some(1) {
            synced = true;
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(synced, "block did not propagate two hops");
    assert_eq!(
        node3
            .chain
            .lock()
            .await
            .state
            .get_balance(&recipient.address),
        1_000_000_000_000
    );

    for d in &dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}
