pub mod p2p;
pub mod rpc;

use p2p::OutboundGossip;
use serde_json::{json, Value};
use sled::Db;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use takt_core::{
    compute_block_reward_pulse, encode_transfer_binary, generate_keypair_from_seed,
    generate_keypair_random, hash_meets_difficulty, sign_message, BASE_TX_FEE_PULSE,
    Block, ChainState, SignedTransaction, TaktKeypair, TxPayload,
};
use tokio::sync::{broadcast, Mutex};
use tokio::time::{sleep, Duration};

pub const GENESIS_TIMESTAMP: u64 = 1_765_584_000;

pub struct PersistentChain {
    pub db: Db,
    pub state: ChainState,
    pub seen_txs: HashSet<String>,
}

impl PersistentChain {
    pub fn open(
        data_dir: &str,
        chain_id: u64,
        genesis_miner_address: Option<&str>,
    ) -> Result<Self, String> {
        let db = sled::open(data_dir).map_err(|e| format!("sled open error: {e}"))?;
        let state = if let Some(bytes) = db.get("meta:state").map_err(|e| e.to_string())? {
            serde_json::from_slice::<ChainState>(&bytes).map_err(|e| e.to_string())?
        } else {
            let mut st = ChainState::new(chain_id);
            if let Some(miner_addr) = genesis_miner_address {
                let genesis = ChainState::genesis_block(chain_id, miner_addr, GENESIS_TIMESTAMP);
                st.apply_block(&genesis).map_err(|e| e.to_string())?;
                let blk_bytes = serde_json::to_vec(&genesis).map_err(|e| e.to_string())?;
                db.insert(block_key(0), blk_bytes).map_err(|e| e.to_string())?;
                let st_bytes = serde_json::to_vec(&st).map_err(|e| e.to_string())?;
                db.insert("meta:state", st_bytes).map_err(|e| e.to_string())?;
                db.flush().map_err(|e| e.to_string())?;
            }
            st
        };

        Ok(Self {
            db,
            state,
            seen_txs: HashSet::new(),
        })
    }

    pub fn has_any_blocks(&self) -> bool {
        self.state.tip_hash != "00".repeat(32)
    }

    pub fn save_block_and_state(&self, block: &Block) -> Result<(), String> {
        let blk_bytes = serde_json::to_vec(block).map_err(|e| e.to_string())?;
        self.db
            .insert(block_key(block.header.height), blk_bytes)
            .map_err(|e| e.to_string())?;
        let st_bytes = serde_json::to_vec(&self.state).map_err(|e| e.to_string())?;
        self.db.insert("meta:state", st_bytes).map_err(|e| e.to_string())?;
        self.db.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_block(&self, height: u64) -> Option<Block> {
        let bytes = self.db.get(block_key(height)).ok().flatten()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn recent_blocks(&self, limit: usize) -> Vec<Block> {
        if !self.has_any_blocks() {
            return vec![];
        }
        let mut out = Vec::new();
        let start = self.state.height;
        let min_h = start.saturating_sub(limit.saturating_sub(1) as u64);
        for h in (min_h..=start).rev() {
            if let Some(b) = self.get_block(h) {
                out.push(b);
            }
        }
        out
    }

    pub fn get_blocks_from(&self, from_height: u64, limit: usize) -> Vec<Block> {
        if !self.has_any_blocks() || from_height > self.state.height {
            return vec![];
        }
        let end = (from_height + limit as u64 - 1).min(self.state.height);
        let mut out = Vec::new();
        for h in from_height..=end {
            if let Some(b) = self.get_block(h) {
                out.push(b);
            }
        }
        out
    }
}

fn block_key(height: u64) -> [u8; 14] {
    let mut k = [0u8; 14];
    k[0..6].copy_from_slice(b"block:");
    k[6..14].copy_from_slice(&height.to_be_bytes());
    k
}

pub struct NodeShared {
    pub chain: Mutex<PersistentChain>,
    pub mempool: Mutex<Vec<SignedTransaction>>,
    pub connected_peers: Mutex<BTreeSet<String>>,
    pub gossip_tx: broadcast::Sender<OutboundGossip>,
    pub miner_keypair: TaktKeypair,
    pub miner_address: String,
    pub is_mining: bool,
}

impl NodeShared {
    pub fn new(
        data_dir: &str,
        chain_id: u64,
        miner_seed_hex: Option<&str>,
        miner_address_override: Option<&str>,
        init_genesis: bool,
        is_mining: bool,
    ) -> Result<Arc<Self>, String> {
        let kp = if let Some(seed_hex) = miner_seed_hex {
            let clean = seed_hex.strip_prefix("0x").unwrap_or(seed_hex);
            let bytes = hex::decode(clean).map_err(|e| format!("bad miner seed hex: {e}"))?;
            if bytes.len() != 32 {
                return Err("miner seed hex must be 32 bytes (64 hex chars)".into());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            generate_keypair_from_seed(arr).map_err(|e| e.to_string())?
        } else {
            generate_keypair_random().map_err(|e| e.to_string())?
        };

        let miner_address = miner_address_override
            .map(|s| s.to_string())
            .unwrap_or_else(|| kp.address.clone());
        let genesis_addr = if init_genesis {
            Some(miner_address.as_str())
        } else {
            None
        };
        let chain = PersistentChain::open(data_dir, chain_id, genesis_addr)?;
        let (gossip_tx, _) = broadcast::channel(256);

        Ok(Arc::new(Self {
            chain: Mutex::new(chain),
            mempool: Mutex::new(Vec::new()),
            connected_peers: Mutex::new(BTreeSet::new()),
            gossip_tx,
            miner_keypair: kp,
            miner_address,
            is_mining,
        }))
    }

    pub async fn mark_peer_connected(&self, peer: &str, connected: bool) {
        let mut peers = self.connected_peers.lock().await;
        if connected {
            peers.insert(peer.to_string());
        } else {
            peers.remove(peer);
        }
    }

    pub async fn chain_info(&self) -> Value {
        let st = self.chain.lock().await;
        let mp = self.mempool.lock().await;
        let peers = self.connected_peers.lock().await;
        let reward = compute_block_reward_pulse(st.state.height);
        let open_channels = st
            .state
            .channels
            .values()
            .filter(|c| matches!(c.status, takt_core::ChannelStatus::OPEN))
            .count();
        let closed_channels = st
            .state
            .channels
            .values()
            .filter(|c| matches!(c.status, takt_core::ChannelStatus::CLOSED))
            .count();
        json!({
            "protocol": "Takt (TAKT)",
            "specVersion": "1.3",
            "chainId": st.state.chain_id,
            "height": st.state.height,
            "hasGenesis": st.has_any_blocks(),
            "tipHash": st.state.tip_hash,
            "difficulty": st.state.difficulty,
            "blockRewardPulse": reward.to_string(),
            "totalMintedPulse": st.state.total_minted_pulse.to_string(),
            "totalBurnedPulse": st.state.total_burned_pulse.to_string(),
            "totalWork": st.state.cumulative_work.to_string(),
            "accountCount": st.state.accounts.len(),
            "openChannelCount": open_channels,
            "closedChannelCount": closed_channels,
            "mempoolCount": mp.len(),
            "peerCount": peers.len(),
            "peers": peers.iter().cloned().collect::<Vec<_>>(),
            "minerAddress": self.miner_address,
            "isMining": self.is_mining,
        })
    }

    pub async fn pending_nonce_for(&self, address: &str) -> u64 {
        let mp = self.mempool.lock().await;
        let mut max_plus_one = 0u64;
        for tx in mp.iter() {
            let sender_match = match &tx.payload {
                TxPayload::Transfer { sender, .. }
                | TxPayload::OpenChannel { sender, .. } => sender == address,
                TxPayload::CloseChannel { .. } | TxPayload::RefundChannel { .. } => {
                    takt_core::derive_address_from_pubkey(
                        &hex::decode(&tx.public_key_hex).unwrap_or_default(),
                    )
                    .map(|a| a == address)
                    .unwrap_or(false)
                }
            };
            if sender_match && tx.nonce + 1 > max_plus_one {
                max_plus_one = tx.nonce + 1;
            }
        }
        max_plus_one
    }

    pub async fn submit_tx(
        &self,
        tx: SignedTransaction,
        gossip: bool,
    ) -> Result<String, String> {
        let tx_hash_bytes = tx.tx_hash().map_err(|e| e.to_string())?;
        let tx_hash = hex::encode(tx_hash_bytes);

        {
            let mut st = self.chain.lock().await;
            if st.seen_txs.contains(&tx_hash) {
                return Ok(tx_hash);
            }
            // Pre-validate against a simulated copy of current state + mempool
            let mut sim = st.state.clone();
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            let mempool = self.mempool.lock().await;
            for existing in mempool.iter() {
                let _ = sim.apply_tx(existing, st.state.height + 1, now);
            }
            sim.apply_tx(&tx, st.state.height + 1, now)
                .map_err(|e| e.to_string())?;
            st.seen_txs.insert(tx_hash.clone());
        }

        {
            let mut mempool = self.mempool.lock().await;
            mempool.push(tx.clone());
        }

        if gossip {
            let _ = self.gossip_tx.send(OutboundGossip::Tx(tx));
        }
        Ok(tx_hash)
    }

    pub async fn accept_block_from_peer(&self, block: Block) -> Result<bool, String> {
        let mut st = self.chain.lock().await;
        if st.has_any_blocks() && block.header.height <= st.state.height {
            return Ok(false);
        }
        st.state
            .apply_block(&block)
            .map_err(|e| format!("block apply failed: {e}"))?;
        st.save_block_and_state(&block)?;
        drop(st);

        let block_tx_hashes: HashSet<String> = block
            .txs
            .iter()
            .filter_map(|t| t.tx_hash().ok().map(hex::encode))
            .collect();
        if !block_tx_hashes.is_empty() {
            let mut mp = self.mempool.lock().await;
            mp.retain(|t| {
                t.tx_hash()
                    .ok()
                    .map(|h| !block_tx_hashes.contains(&hex::encode(h)))
                    .unwrap_or(false)
            });
        }
        Ok(true)
    }

    pub async fn accept_blocks(&self, mut blocks: Vec<Block>) -> usize {
        blocks.sort_by_key(|b| b.header.height);
        let mut count = 0;
        for b in blocks {
            if let Ok(true) = self.accept_block_from_peer(b).await {
                count += 1;
            }
        }
        count
    }

    pub async fn mine_one_block_sync(&self) -> Result<Block, String> {
        let (candidate, _) = {
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            let mempool = self.mempool.lock().await.clone();
            let st = self.chain.lock().await;
            st.state
                .build_candidate_block(&self.miner_address, mempool, now)
                .map_err(|e| e.to_string())?
        };

        let mined = tokio::task::spawn_blocking(move || {
            let mut b = candidate;
            loop {
                let p = b.header.pow_hash();
                if hash_meets_difficulty(&p, b.header.difficulty) {
                    b.pow_hash = hex::encode(p);
                    b.hash = b.header.block_hash_hex();
                    return b;
                }
                b.header.nonce = b.header.nonce.wrapping_add(1);
            }
        })
        .await
        .map_err(|e| e.to_string())?;

        let accepted = self.accept_block_from_peer(mined.clone()).await?;
        if accepted {
            let _ = self.gossip_tx.send(OutboundGossip::Block(mined.clone()));
            Ok(mined)
        } else {
            Err("mined block became stale".into())
        }
    }

    pub async fn send_faucet(&self, recipient: &str, amount_pulse: u128) -> Result<Value, String> {
        if amount_pulse == 0 || amount_pulse > 50_000_000_000_000 {
            return Err("faucet amount must be between 1 pulse and 50 TAKT".into());
        }
        let chain_id;
        let next_nonce;
        {
            let st = self.chain.lock().await;
            chain_id = st.state.chain_id;
            if chain_id == takt_core::MAINNET_CHAIN_ID {
                return Err(
                    "faucet is permanently disabled on Takt Mainnet (chain_id=71400)".into(),
                );
            }
            let confirmed_nonce = st.state.get_nonce(&self.miner_keypair.address);
            let pending = self.pending_nonce_for(&self.miner_keypair.address).await;
            next_nonce = confirmed_nonce.max(pending);
            let bal = st.state.get_balance(&self.miner_keypair.address);
            if bal < amount_pulse + BASE_TX_FEE_PULSE {
                return Err(format!(
                    "faucet/miner treasury empty or syncing yet (bal={bal} pulse)"
                ));
            }
        }

        let preimage = encode_transfer_binary(
            chain_id,
            next_nonce,
            &self.miner_keypair.address,
            recipient,
            amount_pulse,
            BASE_TX_FEE_PULSE,
        )
        .map_err(|e| e.to_string())?;
        let sig = sign_message(&preimage, &self.miner_keypair.secret_key)
            .map_err(|e| e.to_string())?;

        let tx = SignedTransaction {
            chain_id,
            nonce: next_nonce,
            payload: TxPayload::Transfer {
                sender: self.miner_keypair.address.clone(),
                recipient: recipient.to_string(),
                amount_pulse: amount_pulse.to_string(),
                fee_pulse: BASE_TX_FEE_PULSE.to_string(),
            },
            public_key_hex: hex::encode(self.miner_keypair.public_key),
            signature_hex: hex::encode(sig),
        };
        let tx_hash = self.submit_tx(tx, true).await?;
        Ok(json!({
            "txHash": tx_hash,
            "from": self.miner_keypair.address,
            "to": recipient,
            "amountPulse": amount_pulse.to_string(),
            "status": "MEMPOOL_QUEUED"
        }))
    }
}

pub async fn run_miner_loop(shared: Arc<NodeShared>, pace_secs: u64) {
    use tokio::time::Instant;
    let pace = Duration::from_secs(pace_secs.max(1));
    let mut deadline = Instant::now();
    loop {
        if let Err(e) = shared.mine_one_block_sync().await {
            eprintln!("[miner] warning: {e}");
            sleep(Duration::from_secs(2)).await;
            deadline = Instant::now();
            continue;
        }
        let info = shared.chain_info().await;
        println!(
            "[miner] mined block height={} tip={} burned={} mempool={}",
            info["height"], info["tipHash"], info["totalBurnedPulse"], info["mempoolCount"]
        );
        // Blok araligini "kaz + 20 sn bekle" yerine hedef zamanla sabitle:
        // boylece zorluk iki yonlu calisir (sadece dusmez).
        deadline += pace;
        let now = Instant::now();
        if deadline > now {
            sleep(deadline - now).await;
        } else {
            deadline = now;
        }
    }
}
