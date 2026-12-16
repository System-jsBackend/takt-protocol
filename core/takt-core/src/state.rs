use crate::constants::{
    compute_block_reward_pulse, compute_fee_split, BASE_TX_FEE_PULSE, LWMA_WINDOW, MAX_BLOCK_TXS,
    MAX_FUTURE_BLOCK_DRIFT_SEC, MEDIAN_TIME_PAST_WINDOW, PULSE_PER_TAKT,
};
use crate::crypto::{
    derive_address_from_pubkey, keccak_256, sha3_256, verify_keccak_chain, verify_signature,
};
use crate::pow::{effective_difficulty, eval_takt_rx_pow, hash_meets_difficulty, next_difficulty};
use crate::wire::{decode_hex32, derive_channel_id, SignedTransaction, TxPayload, WireError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("wire error: {0}")]
    Wire(#[from] WireError),
    #[error("wrong chain_id: expected {expected}, got {got}")]
    WrongChainId { expected: u64, got: u64 },
    #[error("fee {0} below BASE_TX_FEE_PULSE")]
    FeeTooLow(u128),
    #[error("invalid public key or signer address mismatch")]
    SignerMismatch,
    #[error("invalid ML-DSA-65 signature")]
    InvalidSignature,
    #[error("invalid nonce: expected {expected}, got {got}")]
    InvalidNonce { expected: u64, got: u64 },
    #[error("insufficient balance: have {have}, need {need}")]
    InsufficientBalance { have: u128, need: u128 },
    #[error("invalid transaction parameters: {0}")]
    InvalidTx(String),
    #[error("channel not found: {0}")]
    ChannelNotFound(String),
    #[error("channel is not OPEN")]
    ChannelNotOpen,
    #[error("hashchain verification failed")]
    InvalidHashchainProof,
    #[error("block validation error: {0}")]
    InvalidBlock(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountState {
    pub balance_pulse: u128,
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ChannelStatus {
    OPEN,
    CLOSED,
    REFUNDED,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelState {
    pub channel_id: String,
    pub sender: String,
    pub recipient: String,
    pub deposit_pulse: u128,
    pub root_hash_hex: String,
    pub max_steps: u32,
    pub unit_price_pulse: u128,
    pub expires_at: u64,
    pub status: ChannelStatus,
    pub settled_amount_pulse: u128,
    pub steps_settled: u32,
    pub opened_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub chain_id: u64,
    pub prev_hash: String,
    pub tx_root: String,
    pub state_root: String,
    pub timestamp: u64,
    pub difficulty: u64,
    pub nonce: u64,
    pub miner_address: String,
    pub reward_pulse: String,
    pub burned_pulse: String,
}

impl BlockHeader {
    pub fn pow_input_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.height.to_be_bytes());
        buf.extend_from_slice(self.prev_hash.as_bytes());
        buf.extend_from_slice(self.tx_root.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.difficulty.to_be_bytes());
        buf.extend_from_slice(self.miner_address.as_bytes());
        buf
    }

    pub fn pow_hash(&self) -> [u8; 32] {
        eval_takt_rx_pow(&self.pow_input_bytes(), self.nonce)
    }

    pub fn block_hash(&self) -> [u8; 32] {
        let mut buf = self.pow_input_bytes();
        buf.extend_from_slice(self.state_root.as_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(self.reward_pulse.as_bytes());
        buf.extend_from_slice(self.burned_pulse.as_bytes());
        sha3_256(&buf)
    }

    pub fn block_hash_hex(&self) -> String {
        hex::encode(self.block_hash())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub hash: String,
    pub pow_hash: String,
    pub txs: Vec<SignedTransaction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainState {
    pub chain_id: u64,
    pub height: u64,
    pub tip_hash: String,
    pub difficulty: u64,
    pub recent_timestamps: Vec<u64>,
    pub total_minted_pulse: u128,
    pub total_burned_pulse: u128,
    /// Kümülatif iş (Σ difficulty). Fork-choice için temel; eski kayıtlarla uyumlu.
    #[serde(default)]
    pub cumulative_work: u128,
    pub accounts: BTreeMap<String, AccountState>,
    pub channels: BTreeMap<String, ChannelState>,
}

impl ChainState {
    pub fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            height: 0,
            tip_hash: "00".repeat(32),
            difficulty: 16,
            recent_timestamps: vec![],
            total_minted_pulse: 0,
            total_burned_pulse: 0,
            cumulative_work: 0,
            accounts: BTreeMap::new(),
            channels: BTreeMap::new(),
        }
    }

    pub fn genesis_block(chain_id: u64, miner_address: &str, timestamp: u64) -> Block {
        // 100% Fair Launch genesis: 0 premine, zero genesis coins allocated without PoW.
        // Only the PoW block 0 base reward (8 TAKT) is minted when mined or genesis initialized.
        let reward = compute_block_reward_pulse(0);
        let mut temp_state = Self::new(chain_id);
        temp_state.accounts.insert(
            miner_address.to_string(),
            AccountState {
                balance_pulse: reward,
                nonce: 0,
            },
        );
        temp_state.total_minted_pulse = reward;
        let state_root = temp_state.compute_state_root();
        let tx_root = hex::encode(sha3_256(b"TAKT_GENESIS_EMPTY_TXS"));
        let mut header = BlockHeader {
            height: 0,
            chain_id,
            prev_hash: "00".repeat(32),
            tx_root,
            state_root,
            timestamp,
            difficulty: 16,
            nonce: 0,
            miner_address: miner_address.to_string(),
            reward_pulse: reward.to_string(),
            burned_pulse: "0".to_string(),
        };
        let mut n = 0u64;
        loop {
            header.nonce = n;
            let p = header.pow_hash();
            if hash_meets_difficulty(&p, header.difficulty) {
                let hash = header.block_hash_hex();
                return Block {
                    header,
                    hash,
                    pow_hash: hex::encode(p),
                    txs: vec![],
                };
            }
            n = n.wrapping_add(1);
        }
    }

    pub fn compute_state_root(&self) -> String {
        let serialized =
            serde_json::to_vec(&(&self.accounts, &self.channels, self.total_burned_pulse))
                .unwrap_or_default();
        hex::encode(sha3_256(&serialized))
    }

    pub fn get_balance(&self, address: &str) -> u128 {
        self.accounts
            .get(address)
            .map(|a| a.balance_pulse)
            .unwrap_or(0)
    }

    pub fn get_nonce(&self, address: &str) -> u64 {
        self.accounts.get(address).map(|a| a.nonce).unwrap_or(0)
    }

    /// Median of the last `MEDIAN_TIME_PAST_WINDOW` block timestamps (Bitcoin-style).
    /// `None` while the chain has fewer than two post-genesis timestamps.
    pub fn median_time_past(&self) -> Option<u64> {
        if self.recent_timestamps.len() < 2 {
            return None;
        }
        let start = self
            .recent_timestamps
            .len()
            .saturating_sub(MEDIAN_TIME_PAST_WINDOW);
        let mut window: Vec<u64> = self.recent_timestamps[start..].to_vec();
        window.sort_unstable();
        Some(window[window.len() / 2])
    }

    pub fn apply_tx(
        &mut self,
        tx: &SignedTransaction,
        block_height: u64,
        block_time: u64,
    ) -> Result<(u128, u128), StateError> {
        if tx.chain_id != self.chain_id {
            return Err(StateError::WrongChainId {
                expected: self.chain_id,
                got: tx.chain_id,
            });
        }
        let fee = tx.fee_pulse()?;
        if fee < BASE_TX_FEE_PULSE {
            return Err(StateError::FeeTooLow(fee));
        }

        let pubkey = hex::decode(
            tx.public_key_hex
                .strip_prefix("0x")
                .unwrap_or(&tx.public_key_hex),
        )
        .map_err(|e| WireError::Hex(e.to_string()))?;
        let sig = hex::decode(
            tx.signature_hex
                .strip_prefix("0x")
                .unwrap_or(&tx.signature_hex),
        )
        .map_err(|e| WireError::Hex(e.to_string()))?;
        let signer_addr =
            derive_address_from_pubkey(&pubkey).map_err(|_| StateError::SignerMismatch)?;
        let preimage = tx.signing_preimage()?;

        if !verify_signature(&preimage, &sig, &pubkey) {
            return Err(StateError::InvalidSignature);
        }

        let (burned, miner_fee) = compute_fee_split(fee);

        match &tx.payload {
            TxPayload::Transfer {
                sender,
                recipient,
                amount_pulse,
                ..
            } => {
                if &signer_addr != sender {
                    return Err(StateError::SignerMismatch);
                }
                let amount = amount_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                if amount == 0 {
                    return Err(StateError::InvalidTx("transfer amount must be > 0".into()));
                }
                let _ = crate::crypto::address_to_hash32(recipient)
                    .map_err(|e| StateError::InvalidTx(e.to_string()))?;

                let s = self.accounts.get(sender).cloned().unwrap_or_default();
                if tx.nonce != s.nonce {
                    return Err(StateError::InvalidNonce {
                        expected: s.nonce,
                        got: tx.nonce,
                    });
                }
                let cost = amount
                    .checked_add(fee)
                    .ok_or_else(|| StateError::InvalidTx("u128 overflow".into()))?;
                if s.balance_pulse < cost {
                    return Err(StateError::InsufficientBalance {
                        have: s.balance_pulse,
                        need: cost,
                    });
                }
                self.accounts.insert(
                    sender.clone(),
                    AccountState {
                        balance_pulse: s.balance_pulse - cost,
                        nonce: s.nonce + 1,
                    },
                );
                let r = self.accounts.get(recipient).cloned().unwrap_or_default();
                self.accounts.insert(
                    recipient.clone(),
                    AccountState {
                        balance_pulse: r.balance_pulse.saturating_add(amount),
                        nonce: r.nonce,
                    },
                );
            }
            TxPayload::OpenChannel {
                sender,
                recipient,
                deposit_pulse,
                root_hash_hex,
                max_steps,
                unit_price_pulse,
                expires_at,
                ..
            } => {
                if &signer_addr != sender {
                    return Err(StateError::SignerMismatch);
                }
                if sender == recipient {
                    return Err(StateError::InvalidTx(
                        "sender and recipient must differ".into(),
                    ));
                }
                let _ = crate::crypto::address_to_hash32(recipient)
                    .map_err(|e| StateError::InvalidTx(e.to_string()))?;
                let deposit = deposit_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                let unit_price = unit_price_pulse
                    .parse::<u128>()
                    .map_err(|e| WireError::Amount(e.to_string()))?;
                if *max_steps == 0 || unit_price == 0 || deposit == 0 {
                    return Err(StateError::InvalidTx("invalid channel economics".into()));
                }
                let required = (*max_steps as u128)
                    .checked_mul(unit_price)
                    .ok_or_else(|| StateError::InvalidTx("channel capacity overflow".into()))?;
                if deposit < required {
                    return Err(StateError::InvalidTx(
                        "deposit below max_steps * unit_price".into(),
                    ));
                }
                let root_hash = decode_hex32(root_hash_hex)?;
                let ch_id_bytes =
                    derive_channel_id(self.chain_id, sender, recipient, tx.nonce, &root_hash)?;
                let ch_id = hex::encode(ch_id_bytes);
                if self.channels.contains_key(&ch_id) {
                    return Err(StateError::InvalidTx("channelId already exists".into()));
                }

                let s = self.accounts.get(sender).cloned().unwrap_or_default();
                if tx.nonce != s.nonce {
                    return Err(StateError::InvalidNonce {
                        expected: s.nonce,
                        got: tx.nonce,
                    });
                }
                let cost = deposit
                    .checked_add(fee)
                    .ok_or_else(|| StateError::InvalidTx("u128 overflow".into()))?;
                if s.balance_pulse < cost {
                    return Err(StateError::InsufficientBalance {
                        have: s.balance_pulse,
                        need: cost,
                    });
                }
                self.accounts.insert(
                    sender.clone(),
                    AccountState {
                        balance_pulse: s.balance_pulse - cost,
                        nonce: s.nonce + 1,
                    },
                );
                self.channels.insert(
                    ch_id.clone(),
                    ChannelState {
                        channel_id: ch_id,
                        sender: sender.clone(),
                        recipient: recipient.clone(),
                        deposit_pulse: deposit,
                        root_hash_hex: hex::encode(root_hash),
                        max_steps: *max_steps,
                        unit_price_pulse: unit_price,
                        expires_at: *expires_at,
                        status: ChannelStatus::OPEN,
                        settled_amount_pulse: 0,
                        steps_settled: 0,
                        opened_height: block_height,
                    },
                );
            }
            TxPayload::CloseChannel {
                channel_id_hex,
                final_preimage_hex,
                steps,
                ..
            } => {
                let ch_id = hex::encode(decode_hex32(channel_id_hex)?);
                let ch = self
                    .channels
                    .get(&ch_id)
                    .cloned()
                    .ok_or_else(|| StateError::ChannelNotFound(ch_id.clone()))?;
                if ch.status != ChannelStatus::OPEN {
                    return Err(StateError::ChannelNotOpen);
                }
                if signer_addr != ch.recipient {
                    return Err(StateError::SignerMismatch);
                }
                if *steps == 0 || *steps > ch.max_steps {
                    return Err(StateError::InvalidTx("invalid steps count".into()));
                }

                let r = self
                    .accounts
                    .get(&ch.recipient)
                    .cloned()
                    .unwrap_or_default();
                if tx.nonce != r.nonce {
                    return Err(StateError::InvalidNonce {
                        expected: r.nonce,
                        got: tx.nonce,
                    });
                }

                let root_bytes = decode_hex32(&ch.root_hash_hex)?;
                let preimage_bytes = decode_hex32(final_preimage_hex)?;
                if !verify_keccak_chain(&root_bytes, &preimage_bytes, *steps) {
                    return Err(StateError::InvalidHashchainProof);
                }

                let raw_due = (*steps as u128).saturating_mul(ch.unit_price_pulse);
                let settled = raw_due.min(ch.deposit_pulse);
                let change = ch.deposit_pulse - settled;

                if r.balance_pulse.saturating_add(settled) < fee {
                    return Err(StateError::InsufficientBalance {
                        have: r.balance_pulse.saturating_add(settled),
                        need: fee,
                    });
                }

                self.accounts.insert(
                    ch.recipient.clone(),
                    AccountState {
                        balance_pulse: r.balance_pulse + settled - fee,
                        nonce: r.nonce + 1,
                    },
                );
                if change > 0 {
                    let s = self.accounts.get(&ch.sender).cloned().unwrap_or_default();
                    self.accounts.insert(
                        ch.sender.clone(),
                        AccountState {
                            balance_pulse: s.balance_pulse.saturating_add(change),
                            nonce: s.nonce,
                        },
                    );
                }

                let mut closed_ch = ch;
                closed_ch.status = ChannelStatus::CLOSED;
                closed_ch.settled_amount_pulse = settled;
                closed_ch.steps_settled = *steps;
                self.channels.insert(ch_id, closed_ch);
            }
            TxPayload::RefundChannel { channel_id_hex, .. } => {
                let ch_id = hex::encode(decode_hex32(channel_id_hex)?);
                let ch = self
                    .channels
                    .get(&ch_id)
                    .cloned()
                    .ok_or_else(|| StateError::ChannelNotFound(ch_id.clone()))?;
                if ch.status != ChannelStatus::OPEN {
                    return Err(StateError::ChannelNotOpen);
                }
                if signer_addr != ch.sender {
                    return Err(StateError::SignerMismatch);
                }
                if block_time < ch.expires_at {
                    return Err(StateError::InvalidTx("channel has not expired yet".into()));
                }
                let s = self.accounts.get(&ch.sender).cloned().unwrap_or_default();
                if tx.nonce != s.nonce {
                    return Err(StateError::InvalidNonce {
                        expected: s.nonce,
                        got: tx.nonce,
                    });
                }
                if s.balance_pulse.saturating_add(ch.deposit_pulse) < fee {
                    return Err(StateError::InsufficientBalance {
                        have: s.balance_pulse.saturating_add(ch.deposit_pulse),
                        need: fee,
                    });
                }
                self.accounts.insert(
                    ch.sender.clone(),
                    AccountState {
                        balance_pulse: s.balance_pulse + ch.deposit_pulse - fee,
                        nonce: s.nonce + 1,
                    },
                );
                let mut refunded_ch = ch;
                refunded_ch.status = ChannelStatus::REFUNDED;
                self.channels.insert(ch_id, refunded_ch);
            }
        }

        self.total_burned_pulse = self.total_burned_pulse.saturating_add(burned);
        Ok((burned, miner_fee))
    }

    pub fn compute_tx_root(txs: &[SignedTransaction]) -> Result<String, StateError> {
        if txs.is_empty() {
            return Ok(hex::encode(sha3_256(b"TAKT_EMPTY_TXS")));
        }
        let mut buf = Vec::with_capacity(txs.len() * 32);
        for tx in txs {
            buf.extend_from_slice(&tx.tx_hash()?);
        }
        Ok(hex::encode(sha3_256(&buf)))
    }

    pub fn build_candidate_block(
        &self,
        miner_address: &str,
        txs: Vec<SignedTransaction>,
        timestamp: u64,
    ) -> Result<(Block, Self), StateError> {
        let mut next = self.clone();
        // Konsensus: blok basina tx limiti ve zaman tabani.
        // Madenci saati geride olsa bile gecerli bir blok uretilebilsin diye zaman damgasi
        // onceki bloktan ve MTP'den geriye gitmez (esitlik serbesttir).
        let txs: Vec<SignedTransaction> = txs.into_iter().take(MAX_BLOCK_TXS).collect();
        let prev_ts = self.recent_timestamps.last().copied().unwrap_or(0);
        let mut timestamp = timestamp.max(prev_ts);
        if let Some(mtp) = self.median_time_past() {
            if timestamp < mtp {
                timestamp = mtp;
            }
        }
        let next_height = if self.height == 0 && self.tip_hash == "00".repeat(32) {
            0
        } else {
            self.height + 1
        };

        let mut accepted = Vec::new();
        let mut total_burned = 0u128;
        let mut total_miner_fees = 0u128;
        for tx in txs {
            let mut snapshot = next.clone();
            if let Ok((b, mf)) = snapshot.apply_tx(&tx, next_height, timestamp) {
                next = snapshot;
                total_burned = total_burned.saturating_add(b);
                total_miner_fees = total_miner_fees.saturating_add(mf);
                accepted.push(tx);
            }
        }

        let base_reward = compute_block_reward_pulse(next_height);
        let miner_total = base_reward.saturating_add(total_miner_fees);
        let m = next
            .accounts
            .get(miner_address)
            .cloned()
            .unwrap_or_default();
        next.accounts.insert(
            miner_address.to_string(),
            AccountState {
                balance_pulse: m.balance_pulse.saturating_add(miner_total),
                nonce: m.nonce,
            },
        );
        next.total_minted_pulse = next.total_minted_pulse.saturating_add(base_reward);

        // self.difficulty her zaman BIR SONRAKI blogun zorlugudur (apply_block sonunda guncellenir).
        let prev_ts = self.recent_timestamps.last().copied().unwrap_or(0);
        let expected_diff = if next_height == 0 {
            16
        } else {
            effective_difficulty(self.difficulty, prev_ts, timestamp)
        };
        let tx_root = Self::compute_tx_root(&accepted)?;
        let state_root = next.compute_state_root();
        let header = BlockHeader {
            height: next_height,
            chain_id: self.chain_id,
            prev_hash: self.tip_hash.clone(),
            tx_root,
            state_root,
            timestamp,
            difficulty: expected_diff,
            nonce: 0,
            miner_address: miner_address.to_string(),
            reward_pulse: base_reward.to_string(),
            burned_pulse: total_burned.to_string(),
        };

        let block = Block {
            hash: header.block_hash_hex(),
            pow_hash: hex::encode(header.pow_hash()),
            header,
            txs: accepted,
        };
        Ok((block, next))
    }

    /// Consensus validation that is independent of the wall clock: the validator passes
    /// its current unix time in `now_secs` (kept explicit so tests stay deterministic).
    pub fn apply_block_at(&mut self, block: &Block, now_secs: u64) -> Result<(), StateError> {
        let is_genesis = self.height == 0 && self.tip_hash == "00".repeat(32);
        let expected_height = if is_genesis { 0 } else { self.height + 1 };
        if block.header.height != expected_height {
            return Err(StateError::InvalidBlock(format!(
                "expected height {expected_height}, got {}",
                block.header.height
            )));
        }
        if block.header.chain_id != self.chain_id {
            return Err(StateError::InvalidBlock("wrong block chain_id".into()));
        }
        if block.header.prev_hash != self.tip_hash {
            return Err(StateError::InvalidBlock("prev_hash mismatch".into()));
        }

        // P0: zorluk alani agin bekledigi degerle BIREBIR ayni olmali.
        // Aksi halde bir peer "difficulty=1" yazip sifir isle blok uretebilir.
        let prev_ts = self.recent_timestamps.last().copied().unwrap_or(0);
        let expected_diff = if is_genesis {
            16
        } else {
            effective_difficulty(self.difficulty, prev_ts, block.header.timestamp)
        };
        if block.header.difficulty != expected_diff {
            return Err(StateError::InvalidBlock(format!(
                "difficulty mismatch: expected {expected_diff}, got {}",
                block.header.difficulty
            )));
        }

        let p = block.header.pow_hash();
        if !hash_meets_difficulty(&p, block.header.difficulty) {
            return Err(StateError::InvalidBlock("PoW target not met".into()));
        }
        if hex::encode(p) != block.pow_hash || block.header.block_hash_hex() != block.hash {
            return Err(StateError::InvalidBlock("block hash mismatch".into()));
        }
        let _ = crate::crypto::address_to_hash32(&block.header.miner_address)
            .map_err(|_| StateError::InvalidBlock("invalid miner takt1 address".into()))?;

        // Timestamp kurallari: bir madenci saati geriye cekerek zorlugu dusuremez.
        // NOT: ayni saniyede birden fazla blok mesru olabilir (dusuk zorluk), bu yuzden
        // "esit" zaman damgalari kabul edilir; sadece MTP'nin altina inmek ve zamanda
        // geriye gitmek reddedilir.
        if !is_genesis {
            if let Some(mtp) = self.median_time_past() {
                if block.header.timestamp < mtp {
                    return Err(StateError::InvalidBlock(format!(
                        "timestamp {} below median-time-past {}",
                        block.header.timestamp, mtp
                    )));
                }
            }
            if let Some(prev_ts) = self.recent_timestamps.last() {
                if block.header.timestamp < *prev_ts {
                    return Err(StateError::InvalidBlock(format!(
                        "timestamp {} moved backwards (previous {})",
                        block.header.timestamp, prev_ts
                    )));
                }
            }
            let max_allowed = now_secs.saturating_add(MAX_FUTURE_BLOCK_DRIFT_SEC);
            if block.header.timestamp > max_allowed {
                return Err(StateError::InvalidBlock(format!(
                    "timestamp {} too far in the future (max {})",
                    block.header.timestamp, max_allowed
                )));
            }
        }

        // Blok basina tx limiti (DoS hardening, deterministik).
        if block.txs.len() > MAX_BLOCK_TXS {
            return Err(StateError::InvalidBlock(format!(
                "too many transactions in block: {} > {}",
                block.txs.len(),
                MAX_BLOCK_TXS
            )));
        }

        // tx_root alani bloktaki islemlerle birebir tutmali (mutabakat butunlugu).
        // Genesis, sabit "TAKT_GENESIS_EMPTY_TXS" alan adini kullanir; kontrol genesis disidir.
        if !is_genesis {
            let expected_tx_root = Self::compute_tx_root(&block.txs)?;
            if block.header.tx_root != expected_tx_root {
                return Err(StateError::InvalidBlock(
                    "tx_root mismatch: header does not commit to block transactions".into(),
                ));
            }
        }

        let mut next = self.clone();
        let mut burned_sum = 0u128;
        let mut miner_fees = 0u128;
        for tx in &block.txs {
            let (b, mf) = next.apply_tx(tx, block.header.height, block.header.timestamp)?;
            burned_sum = burned_sum.saturating_add(b);
            miner_fees = miner_fees.saturating_add(mf);
        }

        let expected_reward = compute_block_reward_pulse(block.header.height);
        if block.header.reward_pulse != expected_reward.to_string() {
            return Err(StateError::InvalidBlock("reward_pulse mismatch".into()));
        }
        if block.header.burned_pulse != burned_sum.to_string() {
            return Err(StateError::InvalidBlock("burned_pulse mismatch".into()));
        }

        let m = next
            .accounts
            .get(&block.header.miner_address)
            .cloned()
            .unwrap_or_default();
        next.accounts.insert(
            block.header.miner_address.clone(),
            AccountState {
                balance_pulse: m
                    .balance_pulse
                    .saturating_add(expected_reward)
                    .saturating_add(miner_fees),
                nonce: m.nonce,
            },
        );
        next.total_minted_pulse = next.total_minted_pulse.saturating_add(expected_reward);

        let computed_state_root = next.compute_state_root();
        if block.header.state_root != computed_state_root {
            return Err(StateError::InvalidBlock("state_root mismatch".into()));
        }

        next.height = block.header.height;
        next.tip_hash = block.hash.clone();
        // Genesis zaman damgasi retarget penceresine GIRMEZ; aksi halde
        // "genesis -> simdi" araligi devasa gorunup zorlugu tabana cakiyor.
        if block.header.height > 0 {
            next.recent_timestamps.push(block.header.timestamp);
            if next.recent_timestamps.len() > LWMA_WINDOW {
                let excess = next.recent_timestamps.len() - LWMA_WINDOW;
                next.recent_timestamps.drain(0..excess);
            }
        }
        next.difficulty = next_difficulty(block.header.difficulty, &next.recent_timestamps);
        next.cumulative_work = next
            .cumulative_work
            .saturating_add(block.header.difficulty as u128);

        *self = next;
        Ok(())
    }

    /// Convenience wrapper that validates against the local system clock.
    pub fn apply_block(&mut self, block: &Block) -> Result<(), StateError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.apply_block_at(block, now)
    }
}

pub fn format_takt_amount(pulse: u128) -> String {
    let whole = pulse / PULSE_PER_TAKT;
    let frac = pulse % PULSE_PER_TAKT;
    format!("{whole}.{frac:012}")
}

pub fn keccak_256_hex(data: &[u8]) -> String {
    hex::encode(keccak_256(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::TESTNET_CHAIN_ID;
    use crate::crypto::{generate_keypair_from_seed, sign_message};
    use crate::wire::{
        encode_close_channel_binary, encode_open_channel_binary, encode_refund_channel_binary,
        encode_transfer_binary,
    };
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vectors {
        chain_id: String,
        fee_pulse: String,
        account_a: VecAccount,
        account_b: VecAccount,
        hash_chain: VecHashChain,
        transfer: VecTransfer,
        open_channel: VecOpen,
        close_channel: VecClose,
        refund_channel: VecRefund,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VecAccount {
        address: String,
        public_key_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VecHashChain {
        root_hash_hex: String,
        step50_preimage_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VecTransfer {
        nonce: String,
        amount_pulse: String,
        preimage_hex: String,
        signature_hex: String,
        tx_hash_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VecOpen {
        nonce: String,
        deposit_pulse: String,
        max_steps: u32,
        unit_price_pulse: String,
        expires_at: u64,
        channel_id_hex: String,
        preimage_hex: String,
        signature_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VecClose {
        nonce: String,
        steps: u32,
        final_preimage_hex: String,
        preimage_hex: String,
        signature_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VecRefund {
        nonce: String,
        preimage_hex: String,
        signature_hex: String,
    }

    #[test]
    fn test_cross_language_ts_v1_3_vectors() {
        let json_str = include_str!("../testdata/v1_3_vectors.json");
        let v: Vectors = serde_json::from_str(json_str).unwrap();
        let chain_id: u64 = v.chain_id.parse().unwrap();
        let fee: u128 = v.fee_pulse.parse().unwrap();

        let pk_a = hex::decode(&v.account_a.public_key_hex).unwrap();
        let pk_b = hex::decode(&v.account_b.public_key_hex).unwrap();
        assert_eq!(
            derive_address_from_pubkey(&pk_a).unwrap(),
            v.account_a.address
        );
        assert_eq!(
            derive_address_from_pubkey(&pk_b).unwrap(),
            v.account_b.address
        );

        let transfer_bytes = encode_transfer_binary(
            chain_id,
            v.transfer.nonce.parse().unwrap(),
            &v.account_a.address,
            &v.account_b.address,
            v.transfer.amount_pulse.parse().unwrap(),
            fee,
        )
        .unwrap();
        assert_eq!(hex::encode(&transfer_bytes), v.transfer.preimage_hex);
        assert_eq!(
            hex::encode(sha3_256(&transfer_bytes)),
            v.transfer.tx_hash_hex
        );
        assert!(verify_signature(
            &transfer_bytes,
            &hex::decode(&v.transfer.signature_hex).unwrap(),
            &pk_a
        ));

        let root_hash = decode_hex32(&v.hash_chain.root_hash_hex).unwrap();
        let step50 = decode_hex32(&v.hash_chain.step50_preimage_hex).unwrap();
        assert!(verify_keccak_chain(&root_hash, &step50, 50));

        let open_bytes = encode_open_channel_binary(
            chain_id,
            v.open_channel.nonce.parse().unwrap(),
            &v.account_a.address,
            &v.account_b.address,
            v.open_channel.deposit_pulse.parse().unwrap(),
            &root_hash,
            v.open_channel.max_steps,
            v.open_channel.unit_price_pulse.parse().unwrap(),
            v.open_channel.expires_at,
            fee,
        )
        .unwrap();
        assert_eq!(hex::encode(&open_bytes), v.open_channel.preimage_hex);
        assert!(verify_signature(
            &open_bytes,
            &hex::decode(&v.open_channel.signature_hex).unwrap(),
            &pk_a
        ));

        let ch_id = derive_channel_id(
            chain_id,
            &v.account_a.address,
            &v.account_b.address,
            v.open_channel.nonce.parse().unwrap(),
            &root_hash,
        )
        .unwrap();
        assert_eq!(hex::encode(ch_id), v.open_channel.channel_id_hex);

        let close_bytes = encode_close_channel_binary(
            chain_id,
            v.close_channel.nonce.parse().unwrap(),
            &ch_id,
            &decode_hex32(&v.close_channel.final_preimage_hex).unwrap(),
            v.close_channel.steps,
            fee,
        );
        assert_eq!(hex::encode(&close_bytes), v.close_channel.preimage_hex);
        assert!(verify_signature(
            &close_bytes,
            &hex::decode(&v.close_channel.signature_hex).unwrap(),
            &pk_b
        ));

        let refund_bytes = encode_refund_channel_binary(
            chain_id,
            v.refund_channel.nonce.parse().unwrap(),
            &ch_id,
            fee,
        );
        assert_eq!(hex::encode(&refund_bytes), v.refund_channel.preimage_hex);
        assert!(verify_signature(
            &refund_bytes,
            &hex::decode(&v.refund_channel.signature_hex).unwrap(),
            &pk_a
        ));
    }

    #[test]
    fn test_rejects_block_with_lowered_difficulty() {
        let miner = generate_keypair_from_seed([3u8; 32]).unwrap();
        let mut state = ChainState::new(TESTNET_CHAIN_ID);
        let genesis = ChainState::genesis_block(TESTNET_CHAIN_ID, &miner.address, 1_700_000_000);
        state.apply_block(&genesis).unwrap();
        assert_eq!(state.difficulty, 16);

        let (mut b1, _) = state
            .build_candidate_block(&miner.address, vec![], 1_700_000_020)
            .unwrap();
        assert_eq!(b1.header.difficulty, 16);

        // Saldirgan zorlugu 1'e dusurur ve ~1 hash ile "kazir"
        b1.header.difficulty = 1;
        b1.header.nonce = 0;
        loop {
            let p = b1.header.pow_hash();
            if hash_meets_difficulty(&p, b1.header.difficulty) {
                b1.pow_hash = hex::encode(p);
                b1.hash = b1.header.block_hash_hex();
                break;
            }
            b1.header.nonce = b1.header.nonce.wrapping_add(1);
        }
        assert!(
            state.apply_block(&b1).is_err(),
            "zorluk dusuk blok reddedilmeli"
        );
        assert_eq!(state.height, 0);
    }

    #[test]
    fn test_difficulty_stable_at_target_pace() {
        let miner = generate_keypair_from_seed([4u8; 32]).unwrap();
        let mut state = ChainState::new(TESTNET_CHAIN_ID);
        let mut ts = 1_700_000_000u64;
        let genesis = ChainState::genesis_block(TESTNET_CHAIN_ID, &miner.address, ts);
        state.apply_block(&genesis).unwrap();

        for _ in 0..6 {
            ts += 20;
            let (mut b, _) = state
                .build_candidate_block(&miner.address, vec![], ts)
                .unwrap();
            loop {
                let p = b.header.pow_hash();
                if hash_meets_difficulty(&p, b.header.difficulty) {
                    b.pow_hash = hex::encode(p);
                    b.hash = b.header.block_hash_hex();
                    break;
                }
                b.header.nonce = b.header.nonce.wrapping_add(1);
            }
            state.apply_block(&b).unwrap();
        }
        // 20 sn hedefle madencilik yapilinca zorluk 16 civarinda kalmali (asagi kacmamali)
        assert!(state.difficulty >= 8, "zorluk dustu: {}", state.difficulty);
        assert_eq!(state.cumulative_work, 16 * 7);
        // Genesis zaman damgasi pencerede olmamali
        assert_eq!(state.recent_timestamps.len(), 6);
        assert!(state.recent_timestamps.iter().all(|t| *t > 1_700_000_000));
    }

    #[test]
    fn test_state_machine_security_and_blocks() {
        let miner = generate_keypair_from_seed([1u8; 32]).unwrap();
        let buyer = generate_keypair_from_seed([2u8; 32]).unwrap();
        let mut state = ChainState::new(TESTNET_CHAIN_ID);

        let genesis = ChainState::genesis_block(TESTNET_CHAIN_ID, &miner.address, 1_700_000_000);
        state.apply_block(&genesis).unwrap();
        assert_eq!(state.get_balance(&miner.address), 8_000_000_000_000);

        let transfer_preimage = encode_transfer_binary(
            TESTNET_CHAIN_ID,
            0,
            &miner.address,
            &buyer.address,
            2_000_000_000_000,
            BASE_TX_FEE_PULSE,
        )
        .unwrap();
        let sig = sign_message(&transfer_preimage, &miner.secret_key).unwrap();
        let tx = SignedTransaction {
            chain_id: TESTNET_CHAIN_ID,
            nonce: 0,
            payload: TxPayload::Transfer {
                sender: miner.address.clone(),
                recipient: buyer.address.clone(),
                amount_pulse: "2000000000000".into(),
                fee_pulse: BASE_TX_FEE_PULSE.to_string(),
            },
            public_key_hex: hex::encode(miner.public_key),
            signature_hex: hex::encode(sig),
        };

        // Wrong chain_id must fail
        let mut bad_chain_tx = tx.clone();
        bad_chain_tx.chain_id = 999;
        assert!(state.apply_tx(&bad_chain_tx, 1, 1_700_000_020).is_err());

        // Forged signature must fail
        let mut forged_tx = tx.clone();
        let mut s_bytes = sig;
        s_bytes[0] ^= 0xff;
        forged_tx.signature_hex = hex::encode(s_bytes);
        assert!(state.apply_tx(&forged_tx, 1, 1_700_000_020).is_err());

        // Mine block 1 with valid tx
        let (mut b1, _) = state
            .build_candidate_block(&miner.address, vec![tx.clone()], 1_700_000_020)
            .unwrap();
        loop {
            let p = b1.header.pow_hash();
            if hash_meets_difficulty(&p, b1.header.difficulty) {
                b1.pow_hash = hex::encode(p);
                b1.hash = b1.header.block_hash_hex();
                break;
            }
            b1.header.nonce += 1;
        }
        state.apply_block(&b1).unwrap();
        assert_eq!(state.height, 1);
        assert_eq!(state.get_balance(&buyer.address), 2_000_000_000_000);
        assert_eq!(state.total_burned_pulse, 50_000_000);

        // Nonce replay must fail
        assert!(state.apply_tx(&tx, 2, 1_700_000_040).is_err());
    }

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

    #[test]
    fn test_median_time_past_and_timestamp_rules() {
        let miner = generate_keypair_from_seed([5u8; 32]).unwrap();
        let mut state = ChainState::new(TESTNET_CHAIN_ID);
        let genesis = ChainState::genesis_block(TESTNET_CHAIN_ID, &miner.address, 1_700_000_000);
        state.apply_block(&genesis).unwrap();
        assert!(state.median_time_past().is_none());

        for i in 1..=3u64 {
            let ts = 1_700_000_000 + i * 20;
            let (mut b, _) = state
                .build_candidate_block(&miner.address, vec![], ts)
                .unwrap();
            mine_block(&mut b);
            state.apply_block(&b).unwrap();
        }
        let mtp = state.median_time_past().unwrap();
        assert!(mtp >= 1_700_000_040, "unexpected MTP {mtp}");

        // MTP'den geriye giden zaman damgasi reddedilmeli (zorluk dusurme girisimi).
        let (mut stale, _) = state
            .build_candidate_block(&miner.address, vec![], mtp)
            .unwrap();
        stale.header.timestamp = mtp.saturating_sub(1);
        mine_block(&mut stale);
        let err = state.apply_block(&stale).unwrap_err().to_string();
        assert!(err.contains("median-time-past"), "unexpected error: {err}");
        assert_eq!(state.height, 3);

        // Ayni saniyede gelen bloklar (esit zaman damgasi) mesru kabul edilir; dusuk zorlukta
        // saniyede birden fazla blok uretilebilir.
        let prev_ts = *state.recent_timestamps.last().unwrap();
        let (mut same_ts, _) = state
            .build_candidate_block(&miner.address, vec![], prev_ts)
            .unwrap();
        assert_eq!(same_ts.header.timestamp, prev_ts);
        mine_block(&mut same_ts);
        state.apply_block(&same_ts).unwrap();
        assert_eq!(state.height, 4);

        // Cok ileri tarihli blok, validator saatine gore reddedilmeli.
        let future_ts = 2_000_000_000u64;
        let (mut future, _) = state
            .build_candidate_block(&miner.address, vec![], future_ts)
            .unwrap();
        mine_block(&mut future);
        let err = state
            .apply_block_at(&future, 1_700_000_100)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("too far in the future"),
            "unexpected error: {err}"
        );

        // Ayni blok, kendi zamanina yakin bir saatle gecerli olmali.
        state.apply_block_at(&future, future_ts).unwrap();
        assert_eq!(state.height, 5);
    }

    #[test]
    fn test_block_tx_limit_and_tx_root_commitment() {
        let miner = generate_keypair_from_seed([6u8; 32]).unwrap();
        let buyer = generate_keypair_from_seed([7u8; 32]).unwrap();
        let mut state = ChainState::new(TESTNET_CHAIN_ID);
        let genesis = ChainState::genesis_block(TESTNET_CHAIN_ID, &miner.address, 1_700_000_000);
        state.apply_block(&genesis).unwrap();

        // 205 farkli (nonce artan) islem uret: 200'u gecerli, 5'i limit disi.
        let mut txs: Vec<SignedTransaction> = Vec::new();
        for nonce in 0..(MAX_BLOCK_TXS as u64 + 5) {
            let preimage = encode_transfer_binary(
                TESTNET_CHAIN_ID,
                nonce,
                &miner.address,
                &buyer.address,
                1,
                BASE_TX_FEE_PULSE,
            )
            .unwrap();
            let sig = sign_message(&preimage, &miner.secret_key).unwrap();
            txs.push(SignedTransaction {
                chain_id: TESTNET_CHAIN_ID,
                nonce,
                payload: TxPayload::Transfer {
                    sender: miner.address.clone(),
                    recipient: buyer.address.clone(),
                    amount_pulse: "1".into(),
                    fee_pulse: BASE_TX_FEE_PULSE.to_string(),
                },
                public_key_hex: hex::encode(miner.public_key),
                signature_hex: hex::encode(sig),
            });
        }

        // build_candidate_block fazla islemleri sessizce kirpmali.
        let (candidate, _) = state
            .build_candidate_block(&miner.address, txs.clone(), 1_700_000_020)
            .unwrap();
        assert_eq!(candidate.txs.len(), MAX_BLOCK_TXS);

        // Limitin uzerinde blok reddedilmeli.
        let (mut over, _) = state
            .build_candidate_block(&miner.address, vec![], 1_700_000_020)
            .unwrap();
        over.txs = txs[..(MAX_BLOCK_TXS + 1)].to_vec();
        over.header.tx_root = ChainState::compute_tx_root(&over.txs).unwrap();
        mine_block(&mut over);
        let err = state.apply_block(&over).unwrap_err().to_string();
        assert!(
            err.contains("too many transactions"),
            "unexpected error: {err}"
        );

        // tx_root bloktaki islemleri temsil etmiyorsa reddedilmeli.
        let (mut bad_root, _) = state
            .build_candidate_block(&miner.address, vec![], 1_700_000_020)
            .unwrap();
        bad_root.header.tx_root = "11".repeat(32);
        mine_block(&mut bad_root);
        let err = state.apply_block(&bad_root).unwrap_err().to_string();
        assert!(err.contains("tx_root mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn test_time_decay_lowers_difficulty_after_stall() {
        use crate::constants::DIFFICULTY_DECAY_ACTIVATION_TS;

        let miner = generate_keypair_from_seed([8u8; 32]).unwrap();
        let mut state = ChainState::new(TESTNET_CHAIN_ID);
        let genesis = ChainState::genesis_block(TESTNET_CHAIN_ID, &miner.address, 1_700_000_000);
        state.apply_block(&genesis).unwrap();

        // Zinciri aktivasyon anina kadar kazmak yerine yalnizca zorluk kuralini test edecek
        // durumu kur (aktivasyon oncesi son blok).
        let last_ts = DIFFICULTY_DECAY_ACTIVATION_TS - 100;
        state.height = 5_000;
        state.tip_hash = "ab".repeat(32);
        state.difficulty = 13_428_736;
        state.recent_timestamps = vec![last_ts];
        state.cumulative_work = 0;

        // 900 sn'lik sessizlik: zorluk tabana inmeli (13.4M -> 16).
        let stalled_ts = last_ts + 900;
        assert!(stalled_ts > DIFFICULTY_DECAY_ACTIVATION_TS);
        let (mut b, _) = state
            .build_candidate_block(&miner.address, vec![], stalled_ts)
            .unwrap();
        assert_eq!(
            b.header.difficulty, 16,
            "uzun boslukta zorluk tabana inmeli"
        );
        mine_block(&mut b);
        state.apply_block_at(&b, stalled_ts + 5).unwrap();
        assert_eq!(state.height, 5_001);

        // Bosluk olmadan (20 sn) zorluk dusurulemez: dusuk zorluklu blok reddedilir.
        let next_ts = stalled_ts + 20;
        let (mut fast, _) = state
            .build_candidate_block(&miner.address, vec![], next_ts)
            .unwrap();
        let honest_difficulty = fast.header.difficulty;
        fast.header.difficulty = 16;
        mine_block(&mut fast);
        if honest_difficulty != 16 {
            let err = state
                .apply_block_at(&fast, next_ts + 5)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("difficulty mismatch"),
                "unexpected error: {err}"
            );
        }
    }
}
