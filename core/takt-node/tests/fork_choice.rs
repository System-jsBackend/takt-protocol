use takt_core::{
    encode_transfer_binary, generate_keypair_from_seed, hash_meets_difficulty, sign_message, Block,
    ChainState, SignedTransaction, TaktKeypair, TxPayload, BASE_TX_FEE_PULSE, TESTNET_CHAIN_ID,
};
use takt_node::NodeShared;

fn mine_block(block: &mut Block) {
    loop {
        let p = block.header.pow_hash();
        if hash_meets_difficulty(&p, block.header.difficulty) {
            block.pow_hash = hex::encode(p);
            block.hash = block.header.block_hash_hex();
            return;
        }
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
}

fn transfer(from: &TaktKeypair, to: &str, nonce: u64, amount: u128) -> SignedTransaction {
    let preimage = encode_transfer_binary(
        TESTNET_CHAIN_ID,
        nonce,
        &from.address,
        to,
        amount,
        BASE_TX_FEE_PULSE,
    )
    .unwrap();
    let sig = sign_message(&preimage, &from.secret_key).unwrap();
    SignedTransaction {
        chain_id: TESTNET_CHAIN_ID,
        nonce,
        payload: TxPayload::Transfer {
            sender: from.address.clone(),
            recipient: to.to_string(),
            amount_pulse: amount.to_string(),
            fee_pulse: BASE_TX_FEE_PULSE.to_string(),
        },
        public_key_hex: hex::encode(from.public_key),
        signature_hex: hex::encode(sig),
    }
}

/// `has_any_blocks` sonrasi zinciri ilerletir; dondurulen bloklar gercekten kazilmistir.
fn build_branch(
    genesis: &Block,
    miner: &TaktKeypair,
    timestamps: &[u64],
    first_txs: Vec<SignedTransaction>,
) -> Vec<Block> {
    let mut state = ChainState::new(TESTNET_CHAIN_ID);
    state
        .apply_block_at(genesis, genesis.header.timestamp)
        .unwrap();
    let mut out = Vec::new();
    for (idx, ts) in timestamps.iter().enumerate() {
        let txs = if idx == 0 { first_txs.clone() } else { vec![] };
        let (mut block, _) = state
            .build_candidate_block(&miner.address, txs, *ts)
            .unwrap();
        mine_block(&mut block);
        state.apply_block_at(&block, *ts).unwrap();
        out.push(block);
    }
    out
}

#[tokio::test]
async fn test_heaviest_chain_reorg_and_height_alone_does_not_win() {
    let dir = std::env::temp_dir().join(format!("takt-fork-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let seed_hex = "0c".repeat(32);
    let node = NodeShared::new(
        dir.to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        true,
        false,
    )
    .unwrap();

    let genesis = {
        let st = node.chain.lock().await;
        st.get_block(0).expect("genesis")
    };
    let g = genesis.header.timestamp;
    let miner_a = node.miner_keypair.clone();
    let recipient = generate_keypair_from_seed([0x44u8; 32]).unwrap();

    // 1) Kanonik dal: 20 sn araliklarla 2 blok, ilk blokta gercek bir transfer.
    let tx = transfer(&miner_a, &recipient.address, 0, 1_000_000_000_000);
    let tx_hash = hex::encode(tx.tx_hash().unwrap());
    let canon = build_branch(&genesis, &miner_a, &[g + 20, g + 40], vec![tx]);
    assert_eq!(node.accept_blocks(canon.clone()).await, 2);
    assert_eq!(node.chain_info().await["height"], 2);
    assert_eq!(
        node.chain
            .lock()
            .await
            .state
            .get_balance(&recipient.address),
        1_000_000_000_000
    );

    // 2) Daha agir rakip dal (3 blok, hizli zaman damgalari -> daha yuksek is).
    let miner_b = generate_keypair_from_seed([0x55u8; 32]).unwrap();
    let heavy = build_branch(&genesis, &miner_b, &[g + 1, g + 2, g + 3], vec![]);
    let work_before = { node.chain.lock().await.state.cumulative_work };
    let applied = node.accept_blocks(heavy.clone()).await;
    assert_eq!(applied, 3, "heavier branch must be accepted");
    let info = node.chain_info().await;
    assert_eq!(info["height"], 3);
    assert_eq!(info["tipHash"].as_str().unwrap(), heavy[2].hash);
    assert!(
        { node.chain.lock().await.state.cumulative_work } > work_before,
        "cumulative work must increase"
    );

    // Eski dalin blok kayitlari yeni dalla degistirilmis olmali.
    let stored1 = { node.chain.lock().await.get_block(1).unwrap() };
    assert_eq!(stored1.hash, heavy[0].hash);

    // Orphan kalan transfer yeniden mempool'a girmeli.
    let in_mempool = {
        let mp = node.mempool.lock().await;
        mp.iter()
            .any(|t| t.tx_hash().ok().map(hex::encode).as_deref() == Some(tx_hash.as_str()))
    };
    assert!(in_mempool, "orphan transaction must return to the mempool");

    // 3) Daha uzun ama daha hafif dal (yavas zaman damgalari) kabul edilmemeli:
    //    yukseklik tek basina kazanmaz, kumulatif is kazanir.
    let miner_c = generate_keypair_from_seed([0x66u8; 32]).unwrap();
    let light = build_branch(
        &genesis,
        &miner_c,
        &[g + 300, g + 600, g + 900, g + 1200],
        vec![],
    );
    assert_eq!(
        node.accept_blocks(light).await,
        0,
        "lighter branch must be rejected"
    );
    let info_after = node.chain_info().await;
    assert_eq!(info_after["height"], 3);
    assert_eq!(info_after["tipHash"].as_str().unwrap(), heavy[2].hash);

    // 4) Demet fork noktasinin ALTINDAN (genesis dahil) gelirse de reorg calismali.
    let miner_d = generate_keypair_from_seed([0x88u8; 32]).unwrap();
    let heavy4 = build_branch(&genesis, &miner_d, &[g + 1, g + 2, g + 3, g + 4], vec![]);
    let heavy4_tip = heavy4.last().unwrap().hash.clone();
    let mut with_genesis = vec![genesis.clone()];
    with_genesis.extend(heavy4);
    let applied = node.accept_blocks(with_genesis).await;
    assert_eq!(applied, 4, "batch starting below the fork point must reorg");
    let info_deep = node.chain_info().await;
    assert_eq!(info_deep["height"], 4);
    assert_eq!(info_deep["tipHash"].as_str().unwrap(), heavy4_tip);

    let _ = std::fs::remove_dir_all(&dir);
}

/// P1-1 regresyonu: bos zincirde madenci kendi genesis'ini uretmemeli.
#[tokio::test]
async fn test_miner_refuses_to_build_genesis_on_empty_state() {
    let dir = std::env::temp_dir().join(format!("takt-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed_hex = "0e".repeat(32);
    let node = NodeShared::new(
        dir.to_str().unwrap(),
        TESTNET_CHAIN_ID,
        Some(&seed_hex),
        None,
        false,
        true,
    )
    .unwrap();

    assert_eq!(node.chain_info().await["hasGenesis"], false);
    let err = node.mine_one_block_sync().await.unwrap_err();
    assert!(
        err.contains("empty chain state"),
        "unexpected miner error: {err}"
    );
    assert_eq!(node.chain_info().await["height"], 0);
    assert_eq!(node.chain_info().await["hasGenesis"], false);

    let _ = std::fs::remove_dir_all(&dir);
}
