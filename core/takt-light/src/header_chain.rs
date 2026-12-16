use crate::error::LightClientError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use takt_core::constants::{
    LWMA_WINDOW, MAX_FUTURE_BLOCK_DRIFT_SEC, MEDIAN_TIME_PAST_WINDOW,
};
use takt_core::core2::{ExperimentalStateRootV2, HeaderTrustAnchor, TrustedRootSource};
use takt_core::crypto::address_to_hash32;
use takt_core::pow::{effective_difficulty, hash_meets_difficulty, next_difficulty};
use takt_core::state::BlockHeader;

/// A verified block header stored in [`HeaderChain`] along with its accumulated
/// PoW work and LWMA retargeting state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderNode {
    pub header: BlockHeader,
    pub block_hash: [u8; 32],
    pub block_hash_hex: String,
    pub cumulative_work: u128,
    pub next_difficulty: u64,
    pub recent_timestamps: Vec<u64>,
    pub experimental_v2_root: Option<ExperimentalStateRootV2>,
}

/// Result returned when a header is verified and inserted into [`HeaderChain`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderAcceptOutcome {
    pub block_hash_hex: String,
    pub height: u64,
    pub cumulative_work: u128,
    pub became_best_tip: bool,
    pub reorged: bool,
    pub previous_tip_hash: String,
    pub new_tip_hash: String,
    pub already_known: bool,
}

/// Computes Bitcoin-style Median-Time-Past over the last `MEDIAN_TIME_PAST_WINDOW`
/// timestamps, returning `None` when fewer than 2 post-genesis timestamps exist.
pub fn median_time_past(recent_timestamps: &[u64]) -> Option<u64> {
    if recent_timestamps.len() < 2 {
        return None;
    }
    let start = recent_timestamps
        .len()
        .saturating_sub(MEDIAN_TIME_PAST_WINDOW);
    let mut window: Vec<u64> = recent_timestamps[start..].to_vec();
    window.sort_unstable();
    Some(window[window.len() / 2])
}

/// Light-client header chain verifier with PoW validation, difficulty retargeting +
/// time-decay verification, MTP/drift timestamp rules, cumulative work tracking,
/// and heaviest-chain fork choice (including reorg switching).
#[derive(Debug, Clone)]
pub struct HeaderChain {
    chain_id: u64,
    anchor_height: u64,
    best_tip_hash: String,
    nodes: HashMap<String, HeaderNode>,
}

impl HeaderChain {
    /// Initializes a [`HeaderChain`] from a verified genesis header (`height == 0`).
    pub fn from_genesis(genesis: BlockHeader) -> Result<Self, LightClientError> {
        if genesis.height != 0 {
            return Err(LightClientError::InvalidHeight {
                expected: 0,
                got: genesis.height,
            });
        }
        if genesis.difficulty != 16 {
            return Err(LightClientError::InvalidDifficulty {
                expected: 16,
                got: genesis.difficulty,
            });
        }
        Self::validate_pow_and_miner(&genesis)?;

        let block_hash = genesis.block_hash();
        let block_hash_hex = hex::encode(block_hash);
        let chain_id = genesis.chain_id;
        let next_diff = next_difficulty(genesis.difficulty, &[]);
        let cumulative_work = genesis.difficulty as u128;

        let node = HeaderNode {
            header: genesis,
            block_hash,
            block_hash_hex: block_hash_hex.clone(),
            cumulative_work,
            next_difficulty: next_diff,
            recent_timestamps: Vec::new(),
            experimental_v2_root: None,
        };

        let mut nodes = HashMap::new();
        nodes.insert(block_hash_hex.clone(), node);

        Ok(Self {
            chain_id,
            anchor_height: 0,
            best_tip_hash: block_hash_hex,
            nodes,
        })
    }

    /// Initializes a [`HeaderChain`] from a trusted checkpoint header at any height.
    pub fn from_checkpoint(
        anchor: BlockHeader,
        mut recent_timestamps: Vec<u64>,
        cumulative_work: u128,
        v2_root: Option<ExperimentalStateRootV2>,
    ) -> Result<Self, LightClientError> {
        Self::validate_pow_and_miner(&anchor)?;

        let block_hash = anchor.block_hash();
        let block_hash_hex = hex::encode(block_hash);
        let chain_id = anchor.chain_id;
        let anchor_height = anchor.height;

        if recent_timestamps.len() > LWMA_WINDOW {
            let excess = recent_timestamps.len() - LWMA_WINDOW;
            recent_timestamps.drain(0..excess);
        }
        let next_diff = next_difficulty(anchor.difficulty, &recent_timestamps);

        let sanitized_v2 = match v2_root {
            Some(mut root) => {
                if !root.source.is_independently_trusted() {
                    return Err(LightClientError::UntrustedRootSource);
                }
                if root.height != anchor_height || root.block_hash != block_hash {
                    return Err(LightClientError::AnchorMismatch(
                        "v2 root height/hash does not match checkpoint header".into(),
                    ));
                }
                root.experimental = true;
                Some(root)
            }
            None => None,
        };

        let node = HeaderNode {
            header: anchor,
            block_hash,
            block_hash_hex: block_hash_hex.clone(),
            cumulative_work,
            next_difficulty: next_diff,
            recent_timestamps,
            experimental_v2_root: sanitized_v2,
        };

        let mut nodes = HashMap::new();
        nodes.insert(block_hash_hex.clone(), node);

        Ok(Self {
            chain_id,
            anchor_height,
            best_tip_hash: block_hash_hex,
            nodes,
        })
    }

    fn validate_pow_and_miner(header: &BlockHeader) -> Result<(), LightClientError> {
        let pow = header.pow_hash();
        if !hash_meets_difficulty(&pow, header.difficulty) {
            return Err(LightClientError::PowTargetNotMet {
                difficulty: header.difficulty,
            });
        }
        address_to_hash32(&header.miner_address)
            .map_err(|e| LightClientError::InvalidMinerAddress(e.to_string()))?;
        Ok(())
    }

    /// Verifies a [`BlockHeader`] against its parent (linkage, chain_id, timestamp MTP +
    /// future drift, `effective_difficulty`, PoW, miner address) and inserts it into the
    /// fork tree. Updates `best_tip_hash` when the new branch has strictly greater
    /// `cumulative_work`.
    pub fn verify_and_insert_header(
        &mut self,
        header: BlockHeader,
        now_secs: u64,
    ) -> Result<HeaderAcceptOutcome, LightClientError> {
        if header.chain_id != self.chain_id {
            return Err(LightClientError::WrongChainId {
                expected: self.chain_id,
                got: header.chain_id,
            });
        }

        let parent = self
            .nodes
            .get(&header.prev_hash)
            .ok_or_else(|| LightClientError::UnknownParent(header.prev_hash.clone()))?
            .clone();

        let expected_height = parent.header.height.saturating_add(1);
        if header.height != expected_height {
            return Err(LightClientError::InvalidHeight {
                expected: expected_height,
                got: header.height,
            });
        }
        if header.prev_hash != parent.block_hash_hex {
            return Err(LightClientError::PrevHashMismatch {
                expected: parent.block_hash_hex.clone(),
                got: header.prev_hash.clone(),
            });
        }

        // Timestamp rules matching L1 consensus:
        // 1. Not below Median-Time-Past
        if let Some(mtp) = median_time_past(&parent.recent_timestamps) {
            if header.timestamp < mtp {
                return Err(LightClientError::TimestampBelowMtp {
                    timestamp: header.timestamp,
                    mtp,
                });
            }
        }
        // 2. Not backwards relative to parent
        if let Some(&prev_ts) = parent.recent_timestamps.last() {
            if header.timestamp < prev_ts {
                return Err(LightClientError::TimestampBackwards {
                    timestamp: header.timestamp,
                    previous: prev_ts,
                });
            }
        }
        // 3. Not beyond MAX_FUTURE_BLOCK_DRIFT_SEC
        let max_allowed = now_secs.saturating_add(MAX_FUTURE_BLOCK_DRIFT_SEC);
        if header.timestamp > max_allowed {
            return Err(LightClientError::TimestampTooFarInFuture {
                timestamp: header.timestamp,
                max_allowed,
            });
        }

        // Difficulty rule: effective_difficulty(parent.next_difficulty, prev_ts, header.timestamp)
        let prev_ts = parent.recent_timestamps.last().copied().unwrap_or(0);
        let expected_diff =
            effective_difficulty(parent.next_difficulty, prev_ts, header.timestamp);
        if header.difficulty != expected_diff {
            return Err(LightClientError::InvalidDifficulty {
                expected: expected_diff,
                got: header.difficulty,
            });
        }

        Self::validate_pow_and_miner(&header)?;

        let block_hash = header.block_hash();
        let block_hash_hex = hex::encode(block_hash);

        if let Some(existing) = self.nodes.get(&block_hash_hex) {
            return Ok(HeaderAcceptOutcome {
                block_hash_hex,
                height: existing.header.height,
                cumulative_work: existing.cumulative_work,
                became_best_tip: false,
                reorged: false,
                previous_tip_hash: self.best_tip_hash.clone(),
                new_tip_hash: self.best_tip_hash.clone(),
                already_known: true,
            });
        }

        let mut recent_timestamps = parent.recent_timestamps.clone();
        if header.height > 0 {
            recent_timestamps.push(header.timestamp);
            if recent_timestamps.len() > LWMA_WINDOW {
                let excess = recent_timestamps.len() - LWMA_WINDOW;
                recent_timestamps.drain(0..excess);
            }
        }
        let next_diff = next_difficulty(header.difficulty, &recent_timestamps);
        let cumulative_work = parent
            .cumulative_work
            .saturating_add(header.difficulty as u128);
        let height = header.height;

        let node = HeaderNode {
            header,
            block_hash,
            block_hash_hex: block_hash_hex.clone(),
            cumulative_work,
            next_difficulty: next_diff,
            recent_timestamps,
            experimental_v2_root: None,
        };
        self.nodes.insert(block_hash_hex.clone(), node);

        let previous_tip_hash = self.best_tip_hash.clone();
        let prev_best_work = self.best_tip().cumulative_work;

        let (became_best_tip, reorged) = if cumulative_work > prev_best_work {
            let is_reorg = self
                .nodes
                .get(&block_hash_hex)
                .map(|n| n.header.prev_hash != previous_tip_hash)
                .unwrap_or(false);
            self.best_tip_hash = block_hash_hex.clone();
            (true, is_reorg)
        } else {
            (false, false)
        };

        Ok(HeaderAcceptOutcome {
            block_hash_hex,
            height,
            cumulative_work,
            became_best_tip,
            reorged,
            previous_tip_hash,
            new_tip_hash: self.best_tip_hash.clone(),
            already_known: false,
        })
    }

    /// Anchors an independently trusted [`ExperimentalStateRootV2`] onto a verified header
    /// already present in the chain.
    pub fn attach_v2_root(
        &mut self,
        block_hash_hex: &str,
        mut root: ExperimentalStateRootV2,
    ) -> Result<(), LightClientError> {
        if !root.source.is_independently_trusted() {
            return Err(LightClientError::UntrustedRootSource);
        }
        let node = self
            .nodes
            .get_mut(block_hash_hex)
            .ok_or_else(|| LightClientError::UnknownParent(block_hash_hex.to_string()))?;
        if root.height != node.header.height || root.block_hash != node.block_hash {
            return Err(LightClientError::AnchorMismatch(
                "v2 root height or block_hash does not match header".into(),
            ));
        }
        root.experimental = true;
        node.experimental_v2_root = Some(root);
        Ok(())
    }

    /// Returns the current heaviest-chain tip node.
    pub fn best_tip(&self) -> &HeaderNode {
        self.nodes
            .get(&self.best_tip_hash)
            .expect("best_tip_hash always exists in HeaderChain")
    }

    /// Returns the chain ID of this [`HeaderChain`].
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Returns the anchor height at which this [`HeaderChain`] was initialized.
    pub fn anchor_height(&self) -> u64 {
        self.anchor_height
    }

    /// Returns a verified header node by its hex block hash.
    pub fn get(&self, block_hash_hex: &str) -> Option<&HeaderNode> {
        self.nodes.get(block_hash_hex)
    }

    /// Returns the total number of verified headers (including forks) stored.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if no headers are stored (never true for a constructed `HeaderChain`).
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the canonical (heaviest) chain ordered from anchor height up to `best_tip`.
    pub fn canonical_chain(&self) -> Vec<&HeaderNode> {
        let mut chain = Vec::new();
        let mut cursor = Some(self.best_tip());
        while let Some(node) = cursor {
            chain.push(node);
            if node.header.height == self.anchor_height {
                break;
            }
            cursor = self.nodes.get(&node.header.prev_hash);
        }
        chain.reverse();
        chain
    }

    /// Returns `true` if `block_hash_hex` lies on the current canonical (heaviest) chain.
    pub fn is_canonical(&self, block_hash_hex: &str) -> bool {
        self.canonical_chain()
            .iter()
            .any(|n| n.block_hash_hex == block_hash_hex)
    }

    /// Returns the canonical header at `height`, if present.
    pub fn canonical_header_at_height(&self, height: u64) -> Option<&HeaderNode> {
        self.canonical_chain()
            .into_iter()
            .find(|n| n.header.height == height)
    }
}

impl HeaderTrustAnchor for HeaderChain {
    fn trusted_state_root_v2(
        &self,
        height: u64,
        block_hash: &[u8; 32],
    ) -> Option<ExperimentalStateRootV2> {
        let hash_hex = hex::encode(block_hash);
        if !self.is_canonical(&hash_hex) {
            return None;
        }
        let node = self.nodes.get(&hash_hex)?;
        if node.header.height != height {
            return None;
        }
        let mut root = node.experimental_v2_root.clone()?;
        let tip = self.best_tip();
        root.experimental = true;
        root.source = TrustedRootSource::VerifiedHeaderChain {
            tip_height: tip.header.height,
            cumulative_work: tip.cumulative_work.to_string(),
        };
        Some(root)
    }
}
