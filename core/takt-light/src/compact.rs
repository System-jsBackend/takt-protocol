use crate::error::LightClientError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::constants::MAX_BLOCK_TXS;
use takt_core::core2::ExperimentalStateRootV2;
use takt_core::state::{Block, BlockHeader};
use takt_core::wire::{SignedTransaction, TxPayload};

/// Lightweight transaction summary without post-quantum ML-DSA-65 public key
/// (1,952 bytes) and signature (3,309 bytes), saving >10 KiB JSON per tx.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactTx {
    pub tx_id: [u8; 32],
    pub chain_id: u64,
    pub nonce: u64,
    pub payload: TxPayload,
}

impl CompactTx {
    /// Converts a full [`SignedTransaction`] into a [`CompactTx`] by computing
    /// its canonical `tx_hash` and stripping the ML-DSA-65 key/signature bytes.
    pub fn from_signed(tx: &SignedTransaction) -> Result<Self, LightClientError> {
        let tx_id = tx.tx_hash()?;
        Ok(Self {
            tx_id,
            chain_id: tx.chain_id,
            nonce: tx.nonce,
            payload: tx.payload.clone(),
        })
    }
}

/// Bandwidth-efficient compact block for light clients.
///
/// Carries the [`BlockHeader`], deterministic `tx_ids` (matching `header.tx_root`),
/// optional [`CompactTx`] summaries (stripped of ML-DSA-65 signatures), and an
/// optional [`ExperimentalStateRootV2`] commitment.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactBlock {
    pub header: BlockHeader,
    pub block_hash: String,
    pub tx_ids: Vec<[u8; 32]>,
    pub compact_txs: Vec<CompactTx>,
    pub experimental_v2_root: Option<ExperimentalStateRootV2>,
}

/// Computes the deterministic `tx_root` from ordered transaction IDs using the
/// exact L1 `ChainState::compute_tx_root` SHA3-256 domain rule.
pub fn compute_tx_root_from_ids(tx_ids: &[[u8; 32]]) -> String {
    if tx_ids.is_empty() {
        let mut h = Sha3_256::new();
        h.update(b"TAKT_EMPTY_TXS");
        return hex::encode(h.finalize());
    }
    let mut h = Sha3_256::new();
    for id in tx_ids {
        h.update(id);
    }
    hex::encode(h.finalize())
}

impl CompactBlock {
    /// Builds a [`CompactBlock`] from a full L1 [`Block`].
    pub fn from_block(
        block: &Block,
        experimental_v2_root: Option<ExperimentalStateRootV2>,
    ) -> Result<Self, LightClientError> {
        let mut tx_ids = Vec::with_capacity(block.txs.len());
        let mut compact_txs = Vec::with_capacity(block.txs.len());
        for tx in &block.txs {
            let ctx = CompactTx::from_signed(tx)?;
            tx_ids.push(ctx.tx_id);
            compact_txs.push(ctx);
        }

        let sanitized_v2 = experimental_v2_root.map(|mut v2| {
            v2.experimental = true;
            v2
        });

        Ok(Self {
            header: block.header.clone(),
            block_hash: block.hash.clone(),
            tx_ids,
            compact_txs,
            experimental_v2_root: sanitized_v2,
        })
    }

    /// Builds a header-and-tx-id-only [`CompactBlock`] (omitting `compact_txs` bodies
    /// for minimal bandwidth when the light client only needs `tx_root` inclusion).
    pub fn from_block_ids_only(
        block: &Block,
        experimental_v2_root: Option<ExperimentalStateRootV2>,
    ) -> Result<Self, LightClientError> {
        let mut compact = Self::from_block(block, experimental_v2_root)?;
        compact.compact_txs.clear();
        Ok(compact)
    }

    /// Verifies `block_hash`, `tx_ids.len() <= MAX_BLOCK_TXS`, deterministic
    /// `tx_root`, `compact_txs` alignment (when present), and optional V2 root metadata.
    pub fn verify(&self) -> Result<(), LightClientError> {
        if self.tx_ids.len() > MAX_BLOCK_TXS {
            return Err(LightClientError::InvalidCompactBlock(format!(
                "tx_ids len {} exceeds MAX_BLOCK_TXS {}",
                self.tx_ids.len(),
                MAX_BLOCK_TXS
            )));
        }

        let expected_hash = self.header.block_hash_hex();
        if expected_hash != self.block_hash {
            return Err(LightClientError::InvalidCompactBlock(format!(
                "block_hash mismatch: expected {expected_hash}, got {}",
                self.block_hash
            )));
        }

        let computed_tx_root = compute_tx_root_from_ids(&self.tx_ids);
        if computed_tx_root != self.header.tx_root {
            return Err(LightClientError::InvalidCompactBlock(format!(
                "tx_root mismatch: expected {}, got {computed_tx_root}",
                self.header.tx_root
            )));
        }

        if !self.compact_txs.is_empty() {
            if self.compact_txs.len() != self.tx_ids.len() {
                return Err(LightClientError::InvalidCompactBlock(format!(
                    "compact_txs len {} != tx_ids len {}",
                    self.compact_txs.len(),
                    self.tx_ids.len()
                )));
            }
            for (idx, (id, ctx)) in self
                .tx_ids
                .iter()
                .zip(self.compact_txs.iter())
                .enumerate()
            {
                if &ctx.tx_id != id {
                    return Err(LightClientError::InvalidCompactBlock(format!(
                        "compact_txs[{idx}].tx_id mismatch"
                    )));
                }
                if ctx.chain_id != self.header.chain_id {
                    return Err(LightClientError::InvalidCompactBlock(format!(
                        "compact_txs[{idx}].chain_id {} != header.chain_id {}",
                        ctx.chain_id, self.header.chain_id
                    )));
                }
            }
        }

        if let Some(v2) = &self.experimental_v2_root {
            if !v2.experimental {
                return Err(LightClientError::InvalidCompactBlock(
                    "experimental_v2_root must have experimental=true".into(),
                ));
            }
            if v2.height != self.header.height || v2.block_hash != self.header.block_hash() {
                return Err(LightClientError::InvalidCompactBlock(
                    "experimental_v2_root height or block_hash does not match header".into(),
                ));
            }
        }

        Ok(())
    }

    /// Returns the JSON-serialized byte length of this [`CompactBlock`].
    pub fn serialized_size_bytes(&self) -> Result<usize, LightClientError> {
        serde_json::to_vec(self)
            .map(|v| v.len())
            .map_err(|e| LightClientError::InvalidCompactBlock(e.to_string()))
    }
}
