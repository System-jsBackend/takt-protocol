pub mod p2p;
pub mod rpc;

use p2p::OutboundGossip;
use serde_json::{json, Value};
use sled::Db;
use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use takt_core::{
    compute_block_reward_pulse, encode_transfer_binary, generate_keypair_from_seed,
    generate_keypair_random, hash_meets_difficulty, sign_message, Block, ChainState,
    SignedTransaction, TaktKeypair, TxPayload, BASE_TX_FEE_PULSE, MAX_BLOCK_TXS, MAX_MEMPOOL_TXS,
    MAX_TX_BYTES,
};
use takt_state_tree::{
    collect_block_touched_keys, AccountDelta, ChannelDelta, StateTreeCheckpoint, TaktStateTree,
    UndoEntry,
};
use tokio::sync::{broadcast, Mutex};
use tokio::time::{sleep, Duration};

pub const GENESIS_TIMESTAMP: u64 = 1_765_584_000;

/// En derin kabul edilen yeniden duzenleme (reorg). Daha derin bir zincir geldiyse
/// dugum once "en agir zincir" kuralini uygular; sinir DoS'a karsi korumadir.
pub const MAX_REORG_DEPTH: u64 = 20_000;

pub struct PersistentChain {
    pub db: Db,
    pub state: ChainState,
    /// Experimental Core 2.0 Phase 1 Sparse Merkle Tree shadow state (non-consensus).
    pub state_tree_v2: TaktStateTree,
    pub seen_txs: HashSet<String>,
    /// Deterministik olarak gecersiz bulunan catallanma dallarinin kok blok hash'leri
    /// (bellekte; her acilista bos). Tekrar tekrar genesis'ten replay yapilmasini onler.
    pub rejected_branches: HashSet<String>,
}

impl PersistentChain {
    pub fn open(
        data_dir: &str,
        chain_id: u64,
        genesis_miner_address: Option<&str>,
    ) -> Result<Self, String> {
        let db = sled::open(data_dir).map_err(|e| format!("sled open error: {e}"))?;
        let (state, state_tree_v2) = if let Some(bytes) =
            db.get("meta:state").map_err(|e| e.to_string())?
        {
            let state = serde_json::from_slice::<ChainState>(&bytes).map_err(|e| e.to_string())?;
            let stored_cp = db
                .get("meta:state_tree_v2")
                .map_err(|e| e.to_string())?
                .map(|raw| serde_json::from_slice::<StateTreeCheckpoint>(&raw))
                .transpose()
                .map_err(|e| format!("corrupted meta:state_tree_v2: {e}"))?;
            let undo_entries = db
                .get("meta:state_tree_v2_undo")
                .map_err(|e| e.to_string())?
                .map(|raw| serde_json::from_slice::<Vec<UndoEntry>>(&raw))
                .transpose()
                .map_err(|e| format!("corrupted meta:state_tree_v2_undo: {e}"))?
                .unwrap_or_default();

            let tree = TaktStateTree::load_and_verify_from_chain_state(
                &state,
                stored_cp.as_ref(),
                undo_entries,
            )
            .map_err(|e| format!("state_tree_v2 startup verification failed: {e}"))?;

            if stored_cp.is_none() {
                let cp_bytes = serde_json::to_vec(&tree.checkpoint()).map_err(|e| e.to_string())?;
                db.insert("meta:state_tree_v2", cp_bytes)
                    .map_err(|e| e.to_string())?;
                let undo_bytes =
                    serde_json::to_vec(&tree.export_undo_entries()).map_err(|e| e.to_string())?;
                db.insert("meta:state_tree_v2_undo", undo_bytes)
                    .map_err(|e| e.to_string())?;
                db.flush().map_err(|e| e.to_string())?;
            }
            (state, tree)
        } else {
            let mut st = ChainState::new(chain_id);
            let mut tree = TaktStateTree::from_chain_state(&st).map_err(|e| e.to_string())?;
            if let Some(miner_addr) = genesis_miner_address {
                let genesis = ChainState::genesis_block(chain_id, miner_addr, GENESIS_TIMESTAMP);
                apply_block_with_tree_helper(&mut st, &mut tree, &genesis, GENESIS_TIMESTAMP)?;
                let blk_bytes = serde_json::to_vec(&genesis).map_err(|e| e.to_string())?;
                db.insert(block_key(0), blk_bytes)
                    .map_err(|e| e.to_string())?;
                let st_bytes = serde_json::to_vec(&st).map_err(|e| e.to_string())?;
                db.insert("meta:state", st_bytes)
                    .map_err(|e| e.to_string())?;
                let cp_bytes = serde_json::to_vec(&tree.checkpoint()).map_err(|e| e.to_string())?;
                db.insert("meta:state_tree_v2", cp_bytes)
                    .map_err(|e| e.to_string())?;
                let undo_bytes =
                    serde_json::to_vec(&tree.export_undo_entries()).map_err(|e| e.to_string())?;
                db.insert("meta:state_tree_v2_undo", undo_bytes)
                    .map_err(|e| e.to_string())?;
                db.flush().map_err(|e| e.to_string())?;
            }
            (st, tree)
        };

        Ok(Self {
            db,
            state,
            state_tree_v2,
            seen_txs: HashSet::new(),
            rejected_branches: HashSet::new(),
        })
    }

    pub fn has_any_blocks(&self) -> bool {
        self.state.tip_hash != "00".repeat(32)
    }

    pub fn apply_block_with_tree(&mut self, block: &Block, now_secs: u64) -> Result<(), String> {
        apply_block_with_tree_helper(&mut self.state, &mut self.state_tree_v2, block, now_secs)
    }

    pub fn persist_tree_v2_metadata(&self) -> Result<(), String> {
        let cp_bytes =
            serde_json::to_vec(&self.state_tree_v2.checkpoint()).map_err(|e| e.to_string())?;
        self.db
            .insert("meta:state_tree_v2", cp_bytes)
            .map_err(|e| e.to_string())?;
        let undo_bytes = serde_json::to_vec(&self.state_tree_v2.export_undo_entries())
            .map_err(|e| e.to_string())?;
        self.db
            .insert("meta:state_tree_v2_undo", undo_bytes)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn save_block_and_state(&self, block: &Block) -> Result<(), String> {
        let blk_bytes = serde_json::to_vec(block).map_err(|e| e.to_string())?;
        self.db
            .insert(block_key(block.header.height), blk_bytes)
            .map_err(|e| e.to_string())?;
        let st_bytes = serde_json::to_vec(&self.state).map_err(|e| e.to_string())?;
        self.db
            .insert("meta:state", st_bytes)
            .map_err(|e| e.to_string())?;
        self.persist_tree_v2_metadata()?;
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

    /// Canonical zinciri genesis'ten `height` dahil yeniden oynatip temiz bir durum uretir.
    /// Reorg sirasinda "ortak atadan sonra yeni dali uygulama" icin kullanilir.
    pub fn rebuild_state_upto(&self, height: u64, now: u64) -> Result<ChainState, String> {
        let mut state = ChainState::new(self.state.chain_id);
        for h in 0..=height {
            let block = self
                .get_block(h)
                .ok_or_else(|| format!("missing canonical block {h}"))?;
            state
                .apply_block_at(&block, now)
                .map_err(|e| format!("replay block {h} failed: {e}"))?;
        }
        Ok(state)
    }

    /// `keep_height` ustundeki (eski dal) blok kayitlarini siler.
    pub fn delete_blocks_above(&self, keep_height: u64) -> Result<(), String> {
        let mut stale: Vec<Vec<u8>> = Vec::new();
        for item in self.db.scan_prefix(b"block:") {
            let (key, _) = item.map_err(|e| e.to_string())?;
            if key.len() != 14 {
                continue;
            }
            let height = u64::from_be_bytes(key[6..14].try_into().unwrap_or([0u8; 8]));
            if height > keep_height {
                stale.push(key.to_vec());
            }
        }
        for key in stale {
            self.db.remove(key).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn block_key(height: u64) -> [u8; 14] {
    let mut k = [0u8; 14];
    k[0..6].copy_from_slice(b"block:");
    k[6..14].copy_from_slice(&height.to_be_bytes());
    k
}

fn apply_block_with_tree_helper(
    state: &mut ChainState,
    tree: &mut TaktStateTree,
    block: &Block,
    now_secs: u64,
) -> Result<(), String> {
    let (touched_accts, touched_chans) = collect_block_touched_keys(state, block);
    let prev_accts: Vec<_> = touched_accts
        .iter()
        .map(|addr| state.accounts.get(addr).cloned())
        .collect();
    let prev_chans: Vec<_> = touched_chans
        .iter()
        .map(|cid| state.channels.get(cid).cloned())
        .collect();

    state
        .apply_block_at(block, now_secs)
        .map_err(|e| e.to_string())?;

    let acct_deltas: Vec<AccountDelta<'_>> = touched_accts
        .iter()
        .zip(prev_accts)
        .map(|(addr, prev)| AccountDelta {
            address: addr.as_str(),
            previous: prev,
            updated: state.accounts.get(addr).cloned(),
        })
        .collect();
    let chan_deltas: Vec<ChannelDelta<'_>> = touched_chans
        .iter()
        .zip(prev_chans)
        .map(|(cid, prev)| ChannelDelta {
            channel_id: cid.as_str(),
            previous: prev,
            updated: state.channels.get(cid).cloned(),
        })
        .collect();

    tree.apply_block_delta(
        state.height,
        state.tip_hash.clone(),
        &acct_deltas,
        &chan_deltas,
        state.total_minted_pulse,
        state.total_burned_pulse,
    )
    .map_err(|e| e.to_string())
}

/// Configuration for constructing a [`NodeShared`] instance.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: String,
    pub chain_id: u64,
    pub miner_seed_hex: Option<String>,
    pub miner_address_override: Option<String>,
    pub init_genesis: bool,
    pub is_mining: bool,
    /// Testnet-only gate for experimental Core 2.0 RPCs (`takt_getSnapshot*`,
    /// `takt_verifySnapshot`, `takt_getPruningStatus`, `takt_getRecoveryStatus`, `takt30_*`).
    /// Defaults to `false` and is ALWAYS forced to `false` on `MAINNET_CHAIN_ID` (71400).
    pub experimental_core2_rpc: bool,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            data_dir: "./takt-data".to_string(),
            chain_id: takt_core::TESTNET_CHAIN_ID,
            miner_seed_hex: None,
            miner_address_override: None,
            init_genesis: false,
            is_mining: false,
            experimental_core2_rpc: false,
        }
    }
}

pub struct NodeShared {
    pub data_dir: String,
    pub chain: Mutex<PersistentChain>,
    pub mempool: Mutex<Vec<SignedTransaction>>,
    pub connected_peers: Mutex<BTreeSet<String>>,
    pub gossip_tx: broadcast::Sender<OutboundGossip>,
    pub miner_keypair: TaktKeypair,
    pub miner_address: String,
    pub is_mining: bool,
    /// Strictly `false` on Mainnet (71400) and when `testnet-experimental-rpc` is disabled.
    pub experimental_core2_rpc: bool,
    #[cfg(feature = "testnet-experimental-rpc")]
    pub asset_registry: Mutex<Option<takt_assets::AssetRegistry>>,
    /// Acik P2P baglanti sayaci (inbound + outbound); peer cap icin kullanilir.
    pub active_connections: AtomicUsize,
    /// Peers'ten gorulen en yuksek blok yuksekligi. Madenci bu yukseklige yetismeden
    /// kazmaz; aksi halde geride kalan dugum kendi fork'unu uretirdi.
    pub best_known_height: AtomicU64,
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
        Self::from_config(NodeConfig {
            data_dir: data_dir.to_string(),
            chain_id,
            miner_seed_hex: miner_seed_hex.map(|s| s.to_string()),
            miner_address_override: miner_address_override.map(|s| s.to_string()),
            init_genesis,
            is_mining,
            experimental_core2_rpc: false,
        })
    }

    pub fn from_config(config: NodeConfig) -> Result<Arc<Self>, String> {
        let kp = if let Some(seed_hex) = config.miner_seed_hex.as_deref() {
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

        let miner_address = config
            .miner_address_override
            .clone()
            .unwrap_or_else(|| kp.address.clone());
        let genesis_addr = if config.init_genesis {
            Some(miner_address.as_str())
        } else {
            None
        };
        let chain = PersistentChain::open(&config.data_dir, config.chain_id, genesis_addr)?;
        let effective_chain_id = chain.state.chain_id;
        let effective_experimental_rpc = cfg!(feature = "testnet-experimental-rpc")
            && config.experimental_core2_rpc
            && config.chain_id != takt_core::MAINNET_CHAIN_ID
            && effective_chain_id != takt_core::MAINNET_CHAIN_ID;

        #[cfg(feature = "testnet-experimental-rpc")]
        let asset_registry = if effective_experimental_rpc {
            Some(
                takt_assets::AssetRegistry::new(
                    effective_chain_id,
                    takt_assets::AssetRegistryConfig::default(),
                )
                .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let (gossip_tx, _) = broadcast::channel(256);

        Ok(Arc::new(Self {
            data_dir: config.data_dir,
            chain: Mutex::new(chain),
            mempool: Mutex::new(Vec::new()),
            connected_peers: Mutex::new(BTreeSet::new()),
            gossip_tx,
            miner_keypair: kp,
            miner_address,
            is_mining: config.is_mining,
            experimental_core2_rpc: effective_experimental_rpc,
            #[cfg(feature = "testnet-experimental-rpc")]
            asset_registry: Mutex::new(asset_registry),
            active_connections: AtomicUsize::new(0),
            best_known_height: AtomicU64::new(0),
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
            "mempoolLimit": MAX_MEMPOOL_TXS,
            "maxBlockTxs": MAX_BLOCK_TXS,
            "maxReorgDepth": MAX_REORG_DEPTH,
            "peerCount": peers.len(),
            "bestKnownHeight": self.best_known_height.load(Ordering::Relaxed),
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
                TxPayload::Transfer { sender, .. } | TxPayload::OpenChannel { sender, .. } => {
                    sender == address
                }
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

    fn now_secs() -> u64 {
        chrono::Utc::now().timestamp().max(0) as u64
    }

    pub async fn submit_tx(&self, tx: SignedTransaction, gossip: bool) -> Result<String, String> {
        let tx_hash_bytes = tx.tx_hash().map_err(|e| e.to_string())?;
        let tx_hash = hex::encode(tx_hash_bytes);

        let encoded_len = serde_json::to_vec(&tx).map_err(|e| e.to_string())?.len();
        if encoded_len > MAX_TX_BYTES {
            return Err(format!(
                "transaction too large: {encoded_len} bytes > {MAX_TX_BYTES}"
            ));
        }

        // 1) Mevcut duruma gore on-dogrulama (mempool'daki islemler sirayla uygulanir).
        // Kilit sirasi her yerde chain -> mempool; ters sira deadlock uretir.
        {
            let st = self.chain.lock().await;
            if st.seen_txs.contains(&tx_hash) {
                return Ok(tx_hash);
            }
            let mut sim = st.state.clone();
            let now = Self::now_secs();
            let mempool = self.mempool.lock().await;
            for existing in mempool.iter() {
                let _ = sim.apply_tx(existing, st.state.height + 1, now);
            }
            sim.apply_tx(&tx, st.state.height + 1, now)
                .map_err(|e| e.to_string())?;
        }

        // 2) Mempool kapasitesi + tekrar kontrolu.
        {
            let mut mempool = self.mempool.lock().await;
            let already = mempool
                .iter()
                .any(|t| t.tx_hash().ok().map(hex::encode) == Some(tx_hash.clone()));
            if !already {
                if mempool.len() >= MAX_MEMPOOL_TXS {
                    return Err(format!("mempool full ({MAX_MEMPOOL_TXS} txs)"));
                }
                mempool.push(tx.clone());
            }
        }

        // 3) Gorulen islemlere ekle (tekrar gossip dongusunu keser).
        {
            let mut st = self.chain.lock().await;
            st.seen_txs.insert(tx_hash.clone());
        }

        if gossip {
            let _ = self.gossip_tx.send(OutboundGossip::Tx(tx));
        }
        Ok(tx_hash)
    }

    /// Bloktaki islemleri mempool'dan dusurur.
    async fn cleanup_mempool_included(&self, block: &Block) {
        let hashes: HashSet<String> = block
            .txs
            .iter()
            .filter_map(|t| t.tx_hash().ok().map(hex::encode))
            .collect();
        if hashes.is_empty() {
            return;
        }
        let mut mp = self.mempool.lock().await;
        mp.retain(|t| {
            t.tx_hash()
                .ok()
                .map(|h| !hashes.contains(&hex::encode(h)))
                .unwrap_or(false)
        });
    }

    pub async fn accept_block_from_peer(&self, block: Block) -> Result<bool, String> {
        Ok(self.accept_blocks(vec![block]).await > 0)
    }

    /// Art arda (contiguous) blok demetini kabul eder.
    ///
    /// - Dogrudan tipi uzatan zincir: sirayla uygulanir.
    /// - Catallanma (fork): ortak ata bulunur, yeni dal bastan oynatilir ve **kumulatif is**
    ///   (toplam difficulty) mevcut zincirden buyukse zincir degistirilir (heaviest-chain).
    pub async fn accept_blocks(&self, blocks: Vec<Block>) -> usize {
        let mut blocks = blocks;
        blocks.sort_by_key(|b| b.header.height);
        blocks.dedup_by(|a, b| a.hash == b.hash);
        if blocks.is_empty() {
            return 0;
        }
        if blocks
            .windows(2)
            .any(|w| w[1].header.height != w[0].header.height.saturating_add(1))
        {
            return 0;
        }

        let now = Self::now_secs();
        let mut st = self.chain.lock().await;
        let has_any = st.has_any_blocks();
        let tip = st.state.height;
        let first = blocks[0].header.height;

        let extends_tip = if has_any {
            first == tip.saturating_add(1) && blocks[0].header.prev_hash == st.state.tip_hash
        } else {
            first == 0
        };

        if extends_tip {
            let mut applied: Vec<Block> = Vec::new();
            for b in blocks.iter() {
                if st.apply_block_with_tree(b, now).is_err() {
                    break;
                }
                if st.save_block_and_state(b).is_err() {
                    break;
                }
                applied.push(b.clone());
            }
            if applied.is_empty() {
                return 0;
            }
            let tip_block = applied.last().cloned().unwrap();
            drop(st);
            self.cleanup_mempool_included(&tip_block).await;
            // Alinan blogu yeniden duyur: tek atlamali (star) topoloji zorunlulugu kalkar.
            let _ = self.gossip_tx.send(OutboundGossip::Block(tip_block));
            return applied.len();
        }

        // --- Catallanma / reorg yolu --------------------------------------------
        // Demet, fork noktasinin ALTINDAN baslayabilir (locator tarzi derin senkron).
        // En uzun ortak oneki bul; ilk farkli blok yeni dalin baslangicidir.
        if !st.has_any_blocks() {
            return 0;
        }
        let mut anchor: Option<u64> = None;
        for b in blocks.iter() {
            let h = b.header.height;
            if h > tip {
                break;
            }
            match st.get_block(h) {
                Some(local) if local.hash == b.hash => anchor = Some(h),
                _ => break,
            }
        }
        // Demet fork noktasinin HEMEN ustunden basliyorsa (ilk blok farkli, prev bizim blok):
        if anchor.is_none() && first > 0 {
            if let Some(prev_block) = st.get_block(first - 1) {
                if prev_block.hash == blocks[0].header.prev_hash {
                    anchor = Some(first - 1);
                }
            }
        }
        let Some(anc_h) = anchor else {
            return 0;
        };
        let branch: Vec<Block> = blocks
            .iter()
            .filter(|b| b.header.height > anc_h)
            .cloned()
            .collect();
        if branch.is_empty() {
            return 0;
        }
        if branch[0].header.height != anc_h.saturating_add(1) {
            return 0;
        }
        let Some(anc_block) = st.get_block(anc_h) else {
            return 0;
        };
        if branch[0].header.prev_hash != anc_block.hash {
            return 0;
        }
        // Daha once deterministik olarak GECERSIZ bulunan dal kokunu tekrar oynatma.
        // (Aksi halde peer her yeni blokta genesis'ten replay tetikleyip dugumu kilitler.)
        if st.rejected_branches.contains(&branch[0].hash) {
            return 0;
        }
        if tip.saturating_sub(anc_h) > MAX_REORG_DEPTH {
            return 0;
        }

        let anchor_state = match st.rebuild_state_upto(anc_h, now) {
            Ok(s) => s,
            Err(_) => {
                st.rejected_branches.insert(branch[0].hash.clone());
                return 0;
            }
        };
        let mut new_state = anchor_state.clone();
        for b in branch.iter() {
            if let Err(e) = new_state.apply_block_at(b, now) {
                // Deterministik konsensus hatasi -> dal kokunu kalici olarak isaretle.
                // "too far in the future" saate bagli olabilir; onu isaretleme.
                if !e.to_string().contains("too far in the future") {
                    st.rejected_branches.insert(branch[0].hash.clone());
                }
                return 0;
            }
        }
        // En agir zincir kazanir; esit ise mevcut zincir korunur.
        if new_state.cumulative_work <= st.state.cumulative_work {
            return 0;
        }

        // Core 2.0 SMT'yi ortak ataya geri al ve kazanan dali artimli uygula (derin reorgda tam insa fallback).
        let mut reorged_tree_ok = false;
        if st.state_tree_v2.can_rollback_to(anc_h) && st.state_tree_v2.rollback_to(anc_h).is_ok() {
            let mut cursor_state = anchor_state;
            let mut all_ok = true;
            for b in branch.iter() {
                if apply_block_with_tree_helper(&mut cursor_state, &mut st.state_tree_v2, b, now)
                    .is_err()
                {
                    all_ok = false;
                    break;
                }
            }
            reorged_tree_ok = all_ok;
        }
        if !reorged_tree_ok {
            if let Ok(rebuilt) = TaktStateTree::from_chain_state(&new_state) {
                st.state_tree_v2 = rebuilt;
            }
        }

        let mut orphan_txs: Vec<SignedTransaction> = Vec::new();
        for h in (anc_h.saturating_add(1))..=tip {
            if let Some(b) = st.get_block(h) {
                orphan_txs.extend(b.txs.clone());
            }
        }

        for b in branch.iter() {
            let Ok(bytes) = serde_json::to_vec(b) else {
                return 0;
            };
            if st.db.insert(block_key(b.header.height), bytes).is_err() {
                return 0;
            }
        }
        let Ok(state_bytes) = serde_json::to_vec(&new_state) else {
            return 0;
        };
        if st.db.insert("meta:state", state_bytes).is_err() {
            return 0;
        }
        st.state = new_state;
        let _ = st.persist_tree_v2_metadata();
        // Orphan islemler yeniden kuyruga alinabilsin diye "gorulen" isaretlerini temizle.
        for tx in orphan_txs.iter() {
            if let Ok(h) = tx.tx_hash() {
                st.seen_txs.remove(&hex::encode(h));
            }
        }
        let _ = st.delete_blocks_above(st.state.height);
        let _ = st.db.flush();
        drop(st);

        for tx in orphan_txs {
            let _ = self.submit_tx(tx, true).await;
        }
        if let Some(tip_block) = branch.last().cloned() {
            let _ = self.gossip_tx.send(OutboundGossip::Block(tip_block));
        }
        branch.len()
    }

    /// Tek is parcacikli madencilik (API uyumlulugu icin korunur).
    pub async fn mine_one_block_sync(&self) -> Result<Block, String> {
        self.mine_one_block_with_threads(1).await
    }

    /// `threads` is parcacigi ile paralel nonce taramasi yapar (ilk cozumu paylasir).
    pub async fn mine_one_block_with_threads(&self, threads: usize) -> Result<Block, String> {
        {
            let st = self.chain.lock().await;
            if !st.has_any_blocks() {
                return Err("cannot mine before genesis/sync: empty chain state".into());
            }
        }
        let (candidate, _) = {
            let now = Self::now_secs();
            let mempool = self.mempool.lock().await.clone();
            let st = self.chain.lock().await;
            st.state
                .build_candidate_block(&self.miner_address, mempool, now)
                .map_err(|e| e.to_string())?
        };

        let threads = threads.clamp(1, 64);
        let mined = tokio::task::spawn_blocking(move || {
            let mut mined = candidate;
            if threads == 1 {
                loop {
                    let p = mined.header.pow_hash();
                    if hash_meets_difficulty(&p, mined.header.difficulty) {
                        mined.pow_hash = hex::encode(p);
                        mined.hash = mined.header.block_hash_hex();
                        return mined;
                    }
                    mined.header.nonce = mined.header.nonce.wrapping_add(1);
                }
            }

            let found = std::sync::atomic::AtomicBool::new(false);
            let result: std::sync::Mutex<Option<(u64, [u8; 32])>> = std::sync::Mutex::new(None);
            {
                let header = &mined.header;
                std::thread::scope(|scope| {
                    for worker in 0..threads {
                        let found = &found;
                        let result = &result;
                        scope.spawn(move || {
                            let mut local = header.clone();
                            let mut nonce = worker as u64;
                            let stride = threads as u64;
                            while !found.load(Ordering::Relaxed) {
                                local.nonce = nonce;
                                let p = local.pow_hash();
                                if hash_meets_difficulty(&p, local.difficulty) {
                                    if !found.swap(true, Ordering::Relaxed) {
                                        *result.lock().unwrap() = Some((nonce, p));
                                    }
                                    return;
                                }
                                nonce = nonce.wrapping_add(stride);
                            }
                        });
                    }
                });
            }
            let (nonce, p) = result
                .into_inner()
                .ok()
                .flatten()
                .expect("miner produced no solution");
            mined.header.nonce = nonce;
            mined.pow_hash = hex::encode(p);
            mined.hash = mined.header.block_hash_hex();
            mined
        })
        .await
        .map_err(|e| e.to_string())?;

        let accepted = self.accept_blocks(vec![mined.clone()]).await;
        if accepted > 0 {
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
        let sig =
            sign_message(&preimage, &self.miner_keypair.secret_key).map_err(|e| e.to_string())?;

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

pub async fn run_miner_loop(shared: Arc<NodeShared>, pace_secs: u64, threads: usize) {
    use tokio::time::Instant;
    let pace = Duration::from_secs(pace_secs.max(1));
    let mut deadline = Instant::now();
    loop {
        // P1-1 (tam): zincir yoksa madencilik BASLAMAZ. `--bootnodes` ile bos veri dizininde
        // baslayan bir madenci once senkron olur; aksi halde kendi genesis'ini uretip agdan ayrilirdi.
        let has_chain = { shared.chain.lock().await.has_any_blocks() };
        if !has_chain {
            sleep(Duration::from_secs(1)).await;
            continue;
        }
        // Peer bizden ileriyse once senkron ol; geride kalmis zincirde kazmak fork uretir.
        let local_height = { shared.chain.lock().await.state.height };
        let best_known = shared.best_known_height.load(Ordering::Relaxed);
        if local_height < best_known {
            sleep(Duration::from_secs(1)).await;
            continue;
        }
        if let Err(e) = shared.mine_one_block_with_threads(threads).await {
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
