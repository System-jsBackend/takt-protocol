use crate::error::PruningError;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use takt_core::core2::NetworkContext;
use takt_core::{ChainState, ChannelStatus};
use takt_state_tree::TaktStateTree;

pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Retained difficulty and timestamp history entry for LWMA / MTP continuity after pruning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DifficultyHistoryEntry {
    pub height: u64,
    pub timestamp: u64,
    pub difficulty: u64,
    pub block_hash: String,
}

/// Supply conservation verification summary for a snapshot.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConservationReport {
    pub accounts_total_pulse: u128,
    pub open_channels_locked_pulse: u128,
    pub shielded_pool_pulse: u128,
    pub total_burned_pulse: u128,
    pub total_minted_pulse: u128,
    pub conserved: bool,
}

/// Deterministic state snapshot at a specific block height.
///
/// SECURITY NOTE: A valid snapshot hash alone does NOT prove historical transaction validity.
/// Trustless pruning requires Phase 5 recursive validity proofs (`takt-fold`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateSnapshot {
    pub version: u32,
    pub chain_id: u64,
    pub genesis_hash_hex: String,
    pub height: u64,
    pub tip_hash: String,
    pub state_root: String,
    pub smt_root_v2: String,
    pub state_root_v2: String,
    pub cumulative_work: u128,
    pub shielded_pool_pulse: u128,
    pub difficulty_history: Vec<DifficultyHistoryEntry>,
    pub chain_state: ChainState,
}

/// Manifest describing a deterministic chunked state snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotManifest {
    pub version: u32,
    pub snapshot_hash_hex: String,
    pub chain_id: u64,
    pub genesis_hash_hex: String,
    pub height: u64,
    pub tip_hash: String,
    pub state_root: String,
    pub smt_root_v2: String,
    pub state_root_v2: String,
    pub cumulative_work: String,
    pub total_minted_pulse: String,
    pub total_burned_pulse: String,
    pub account_count: usize,
    pub channel_count: usize,
    pub total_bytes: usize,
    pub chunk_size: usize,
    pub chunk_hashes: Vec<String>,
}

/// Single verifiable chunk of a serialized `StateSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotChunk {
    pub snapshot_hash_hex: String,
    pub chunk_index: usize,
    pub total_chunks: usize,
    pub sha3_256_hex: String,
    pub data: Vec<u8>,
}

impl SnapshotChunk {
    /// Verifies this chunk's payload against its embedded SHA3-256 digest.
    pub fn verify(&self) -> Result<(), PruningError> {
        let actual = sha3_256_hex(&self.data);
        if actual != self.sha3_256_hex {
            return Err(PruningError::ChunkVerificationFailed {
                index: self.chunk_index,
                reason: format!(
                    "sha3-256 mismatch: expected {}, got {}",
                    self.sha3_256_hex, actual
                ),
            });
        }
        Ok(())
    }
}

impl StateSnapshot {
    /// Deterministically builds a `StateSnapshot` from `ChainState` and computes `state_root_v2`.
    pub fn from_chain_state(
        state: &ChainState,
        genesis_hash_hex: impl Into<String>,
        difficulty_history: Vec<DifficultyHistoryEntry>,
    ) -> Result<Self, PruningError> {
        let tree = TaktStateTree::from_chain_state(state)?;
        let state_root = state.compute_state_root();
        Ok(Self {
            version: SNAPSHOT_FORMAT_VERSION,
            chain_id: state.chain_id,
            genesis_hash_hex: genesis_hash_hex.into(),
            height: state.height,
            tip_hash: state.tip_hash.clone(),
            state_root,
            smt_root_v2: tree.smt_root_hex(),
            state_root_v2: tree.state_root_v2_hex(),
            cumulative_work: state.cumulative_work,
            shielded_pool_pulse: 0,
            difficulty_history,
            chain_state: state.clone(),
        })
    }

    pub fn with_shielded_pool(mut self, shielded_pool_pulse: u128) -> Self {
        self.shielded_pool_pulse = shielded_pool_pulse;
        self
    }

    /// Serializes the snapshot to canonical deterministic JSON bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PruningError> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Computes the domain-separated SHA3-256 digest of the canonical snapshot bytes.
    pub fn snapshot_hash_hex(&self) -> Result<String, PruningError> {
        let bytes = self.canonical_bytes()?;
        let mut hasher = Sha3_256::new();
        hasher.update(b"TAKT_SNAPSHOT_V1");
        hasher.update(&bytes);
        Ok(hex::encode(hasher.finalize()))
    }

    /// Splits the snapshot into deterministic fixed-size chunks and builds its `SnapshotManifest`.
    pub fn to_chunks(
        &self,
        chunk_size: usize,
    ) -> Result<(SnapshotManifest, Vec<SnapshotChunk>), PruningError> {
        if chunk_size == 0 {
            return Err(PruningError::PolicyViolation(
                "chunk_size must be greater than zero".to_string(),
            ));
        }
        let bytes = self.canonical_bytes()?;
        let snapshot_hash_hex = {
            let mut hasher = Sha3_256::new();
            hasher.update(b"TAKT_SNAPSHOT_V1");
            hasher.update(&bytes);
            hex::encode(hasher.finalize())
        };

        let raw_chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[]]
        } else {
            bytes.chunks(chunk_size).collect()
        };
        let total_chunks = raw_chunks.len();
        let mut chunk_hashes = Vec::with_capacity(total_chunks);
        let mut chunks = Vec::with_capacity(total_chunks);

        for (idx, slice) in raw_chunks.into_iter().enumerate() {
            let digest = sha3_256_hex(slice);
            chunk_hashes.push(digest.clone());
            chunks.push(SnapshotChunk {
                snapshot_hash_hex: snapshot_hash_hex.clone(),
                chunk_index: idx,
                total_chunks,
                sha3_256_hex: digest,
                data: slice.to_vec(),
            });
        }

        let manifest = SnapshotManifest {
            version: self.version,
            snapshot_hash_hex,
            chain_id: self.chain_id,
            genesis_hash_hex: self.genesis_hash_hex.clone(),
            height: self.height,
            tip_hash: self.tip_hash.clone(),
            state_root: self.state_root.clone(),
            smt_root_v2: self.smt_root_v2.clone(),
            state_root_v2: self.state_root_v2.clone(),
            cumulative_work: self.cumulative_work.to_string(),
            total_minted_pulse: self.chain_state.total_minted_pulse.to_string(),
            total_burned_pulse: self.chain_state.total_burned_pulse.to_string(),
            account_count: self.chain_state.accounts.len(),
            channel_count: self.chain_state.channels.len(),
            total_bytes: bytes.len(),
            chunk_size,
            chunk_hashes,
        };

        Ok((manifest, chunks))
    }

    /// Reassembles a `StateSnapshot` from a manifest and verified chunks.
    pub fn from_chunks(
        manifest: &SnapshotManifest,
        chunks: &[SnapshotChunk],
    ) -> Result<Self, PruningError> {
        if chunks.len() != manifest.chunk_hashes.len() {
            return Err(PruningError::ChunkVerificationFailed {
                index: 0,
                reason: format!(
                    "expected {} chunks, got {}",
                    manifest.chunk_hashes.len(),
                    chunks.len()
                ),
            });
        }

        let mut assembled = Vec::with_capacity(manifest.total_bytes);
        for (expected_idx, expected_hash) in manifest.chunk_hashes.iter().enumerate() {
            let chunk = chunks
                .iter()
                .find(|c| c.chunk_index == expected_idx)
                .ok_or_else(|| PruningError::ChunkVerificationFailed {
                    index: expected_idx,
                    reason: "missing chunk".to_string(),
                })?;

            if chunk.total_chunks != manifest.chunk_hashes.len() {
                return Err(PruningError::ChunkVerificationFailed {
                    index: expected_idx,
                    reason: format!(
                        "total_chunks mismatch: expected {}, got {}",
                        manifest.chunk_hashes.len(),
                        chunk.total_chunks
                    ),
                });
            }
            if chunk.snapshot_hash_hex != manifest.snapshot_hash_hex {
                return Err(PruningError::ChunkVerificationFailed {
                    index: expected_idx,
                    reason: "chunk belongs to a different snapshot_hash_hex".to_string(),
                });
            }

            chunk.verify()?;
            if &chunk.sha3_256_hex != expected_hash {
                return Err(PruningError::ChunkVerificationFailed {
                    index: expected_idx,
                    reason: format!(
                        "manifest chunk hash mismatch: expected {}, got {}",
                        expected_hash, chunk.sha3_256_hex
                    ),
                });
            }
            assembled.extend_from_slice(&chunk.data);
        }

        if assembled.len() != manifest.total_bytes {
            return Err(PruningError::ChunkVerificationFailed {
                index: 0,
                reason: format!(
                    "reassembled byte length mismatch: expected {}, got {}",
                    manifest.total_bytes,
                    assembled.len()
                ),
            });
        }

        let actual_snapshot_hash = {
            let mut hasher = Sha3_256::new();
            hasher.update(b"TAKT_SNAPSHOT_V1");
            hasher.update(&assembled);
            hex::encode(hasher.finalize())
        };
        if actual_snapshot_hash != manifest.snapshot_hash_hex {
            return Err(PruningError::SnapshotHashMismatch {
                expected: manifest.snapshot_hash_hex.clone(),
                got: actual_snapshot_hash,
            });
        }

        let snapshot: StateSnapshot = serde_json::from_slice(&assembled)?;
        if snapshot.height != manifest.height
            || snapshot.tip_hash != manifest.tip_hash
            || snapshot.chain_id != manifest.chain_id
            || snapshot.state_root_v2 != manifest.state_root_v2
        {
            return Err(PruningError::ChainContextMismatch(
                "reassembled snapshot metadata does not match manifest".to_string(),
            ));
        }
        Ok(snapshot)
    }

    /// Computes and validates supply conservation across accounts, open channels, shielded pool, and burn.
    pub fn conservation_report(&self) -> Result<ConservationReport, PruningError> {
        let mut accounts_total_pulse: u128 = 0;
        for (addr, acct) in &self.chain_state.accounts {
            accounts_total_pulse = accounts_total_pulse
                .checked_add(acct.balance_pulse)
                .ok_or_else(|| {
                    PruningError::ConservationViolation(format!(
                        "account balance overflow at {addr}"
                    ))
                })?;
        }

        let mut open_channels_locked_pulse: u128 = 0;
        for (cid, ch) in &self.chain_state.channels {
            if ch.status == ChannelStatus::OPEN {
                open_channels_locked_pulse = open_channels_locked_pulse
                    .checked_add(ch.deposit_pulse)
                    .ok_or_else(|| {
                        PruningError::ConservationViolation(format!(
                            "channel deposit overflow at {cid}"
                        ))
                    })?;
            }
        }

        let total_supply = accounts_total_pulse
            .checked_add(open_channels_locked_pulse)
            .and_then(|v| v.checked_add(self.shielded_pool_pulse))
            .and_then(|v| v.checked_add(self.chain_state.total_burned_pulse))
            .ok_or_else(|| {
                PruningError::ConservationViolation("total supply sum overflowed u128".to_string())
            })?;

        let conserved = total_supply == self.chain_state.total_minted_pulse;
        Ok(ConservationReport {
            accounts_total_pulse,
            open_channels_locked_pulse,
            shielded_pool_pulse: self.shielded_pool_pulse,
            total_burned_pulse: self.chain_state.total_burned_pulse,
            total_minted_pulse: self.chain_state.total_minted_pulse,
            conserved,
        })
    }
}

/// Verifies snapshots and chunked transfers against chain context, `state_root_v2`, and conservation.
pub struct SnapshotVerifier;

impl SnapshotVerifier {
    pub fn verify_chunk(
        chunk: &SnapshotChunk,
        expected_hash_hex: Option<&str>,
    ) -> Result<(), PruningError> {
        chunk.verify()?;
        if let Some(expected) = expected_hash_hex {
            if chunk.sha3_256_hex != expected {
                return Err(PruningError::ChunkVerificationFailed {
                    index: chunk.chunk_index,
                    reason: format!("expected chunk hash {expected}, got {}", chunk.sha3_256_hex),
                });
            }
        }
        Ok(())
    }

    pub fn verify_snapshot(
        snapshot: &StateSnapshot,
        expected_context: Option<&NetworkContext>,
        expected_min_work: Option<u128>,
    ) -> Result<ConservationReport, PruningError> {
        if snapshot.version != SNAPSHOT_FORMAT_VERSION {
            return Err(PruningError::ChainContextMismatch(format!(
                "unsupported snapshot version {}",
                snapshot.version
            )));
        }

        if snapshot.chain_id != snapshot.chain_state.chain_id
            || snapshot.height != snapshot.chain_state.height
            || snapshot.tip_hash != snapshot.chain_state.tip_hash
            || snapshot.cumulative_work != snapshot.chain_state.cumulative_work
        {
            return Err(PruningError::ChainContextMismatch(
                "snapshot header fields diverge from embedded ChainState".to_string(),
            ));
        }

        if let Some(ctx) = expected_context {
            if snapshot.chain_id != ctx.chain_id {
                return Err(PruningError::ChainContextMismatch(format!(
                    "expected chain_id {}, got {}",
                    ctx.chain_id, snapshot.chain_id
                )));
            }
            if !ctx.genesis_hash_hex.is_empty() && snapshot.genesis_hash_hex != ctx.genesis_hash_hex
            {
                return Err(PruningError::ChainContextMismatch(format!(
                    "expected genesis_hash {}, got {}",
                    ctx.genesis_hash_hex, snapshot.genesis_hash_hex
                )));
            }
        }

        if snapshot.height > 0 && snapshot.cumulative_work == 0 {
            return Err(PruningError::ChainContextMismatch(
                "non-genesis snapshot has zero cumulative_work".to_string(),
            ));
        }
        if let Some(min_work) = expected_min_work {
            if snapshot.cumulative_work < min_work {
                return Err(PruningError::ChainContextMismatch(format!(
                    "cumulative_work {} below expected minimum {}",
                    snapshot.cumulative_work, min_work
                )));
            }
        }

        if snapshot.height > 0
            && snapshot.difficulty_history.is_empty()
            && snapshot.chain_state.recent_timestamps.is_empty()
        {
            return Err(PruningError::InvalidDifficultyHistory(
                "non-genesis snapshot missing difficulty/timestamp history".to_string(),
            ));
        }

        if !snapshot.difficulty_history.is_empty() {
            for window in snapshot.difficulty_history.windows(2) {
                if window[1].height <= window[0].height {
                    return Err(PruningError::InvalidDifficultyHistory(
                        "difficulty_history heights must be strictly ascending".to_string(),
                    ));
                }
            }
        }

        let expected_l1_root = snapshot.chain_state.compute_state_root();
        if snapshot.state_root != expected_l1_root {
            return Err(PruningError::L1StateRootMismatch {
                expected: snapshot.state_root.clone(),
                got: expected_l1_root,
            });
        }

        let tree = TaktStateTree::from_chain_state(&snapshot.chain_state)?;
        let actual_smt = tree.smt_root_hex();
        if snapshot.smt_root_v2 != actual_smt {
            return Err(PruningError::SmtRootV2Mismatch {
                expected: snapshot.smt_root_v2.clone(),
                got: actual_smt,
            });
        }
        let actual_v2 = tree.state_root_v2_hex();
        if snapshot.state_root_v2 != actual_v2 {
            return Err(PruningError::StateRootV2Mismatch {
                expected: snapshot.state_root_v2.clone(),
                got: actual_v2,
            });
        }

        let report = snapshot.conservation_report()?;
        if !report.conserved {
            return Err(PruningError::ConservationViolation(format!(
                "accounts ({}) + open_channels ({}) + shielded ({}) + burned ({}) != minted ({})",
                report.accounts_total_pulse,
                report.open_channels_locked_pulse,
                report.shielded_pool_pulse,
                report.total_burned_pulse,
                report.total_minted_pulse
            )));
        }

        Ok(report)
    }

    pub fn verify_manifest_and_chunks(
        manifest: &SnapshotManifest,
        chunks: &[SnapshotChunk],
        expected_context: Option<&NetworkContext>,
        expected_min_work: Option<u128>,
    ) -> Result<StateSnapshot, PruningError> {
        let snapshot = StateSnapshot::from_chunks(manifest, chunks)?;
        Self::verify_snapshot(&snapshot, expected_context, expected_min_work)?;
        Ok(snapshot)
    }
}

pub(crate) fn sha3_256_hex(data: &[u8]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}
