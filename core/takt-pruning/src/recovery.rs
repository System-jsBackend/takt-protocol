use crate::error::PruningError;
use crate::policy::{StateAvailability, StateAvailabilityStatus, MAX_REORG_DEPTH};
use crate::snapshot::{sha3_256_hex, SnapshotManifest};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use takt_core::core2::NodeSyncMode;
use takt_state_tree::{TaktStateTree, UndoEntry};

pub const RECOVERY_CHECKPOINT_VERSION: u32 = 1;

/// Committed recovery point written atomically via temp-file + manifest rename.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCheckpoint {
    pub version: u32,
    pub chain_id: u64,
    pub committed_height: u64,
    pub tip_hash: String,
    pub state_root_v2: String,
    pub snapshot_hash_hex: String,
    pub undo_min_height: u64,
    pub manifest_sha3_256_hex: String,
}

impl RecoveryCheckpoint {
    pub fn from_manifest(
        manifest: &SnapshotManifest,
        undo_min_height: u64,
    ) -> Result<Self, PruningError> {
        let manifest_bytes = serde_json::to_vec(manifest)?;
        Ok(Self {
            version: RECOVERY_CHECKPOINT_VERSION,
            chain_id: manifest.chain_id,
            committed_height: manifest.height,
            tip_hash: manifest.tip_hash.clone(),
            state_root_v2: manifest.state_root_v2.clone(),
            snapshot_hash_hex: manifest.snapshot_hash_hex.clone(),
            undo_min_height,
            manifest_sha3_256_hex: sha3_256_hex(&manifest_bytes),
        })
    }
}

/// Atomically writes `snapshot_manifest.json` and `recovery_checkpoint.json` using `.tmp` staging.
pub fn write_atomic_checkpoint(
    dir: &Path,
    checkpoint: &RecoveryCheckpoint,
    manifest: &SnapshotManifest,
) -> Result<(), PruningError> {
    fs::create_dir_all(dir)?;

    let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
    let compact_manifest = serde_json::to_vec(manifest)?;
    let expected_manifest_hash = sha3_256_hex(&compact_manifest);
    if checkpoint.manifest_sha3_256_hex != expected_manifest_hash {
        return Err(PruningError::AtomicRecoveryFailed(
            "checkpoint manifest_sha3_256_hex does not match manifest".to_string(),
        ));
    }

    let manifest_tmp = dir.join("snapshot_manifest.json.tmp");
    let manifest_final = dir.join("snapshot_manifest.json");
    write_and_sync(&manifest_tmp, &manifest_bytes)?;
    fs::rename(&manifest_tmp, &manifest_final)?;

    let cp_bytes = serde_json::to_vec_pretty(checkpoint)?;
    let cp_tmp = dir.join("recovery_checkpoint.json.tmp");
    let cp_final = dir.join("recovery_checkpoint.json");
    write_and_sync(&cp_tmp, &cp_bytes)?;
    fs::rename(&cp_tmp, &cp_final)?;

    Ok(())
}

/// Recovers the last committed `RecoveryCheckpoint`, cleaning up any uncommitted `.tmp` artifacts
/// left behind by a crash during snapshot/checkpoint writes.
pub fn recover_or_cleanup(dir: &Path) -> Result<Option<RecoveryCheckpoint>, PruningError> {
    if !dir.exists() {
        return Ok(None);
    }

    for tmp_name in ["snapshot_manifest.json.tmp", "recovery_checkpoint.json.tmp"] {
        let tmp_path = dir.join(tmp_name);
        if tmp_path.exists() {
            fs::remove_file(&tmp_path)?;
        }
    }

    let cp_final = dir.join("recovery_checkpoint.json");
    if !cp_final.exists() {
        return Ok(None);
    }

    let cp_bytes = fs::read(&cp_final)?;
    let cp: RecoveryCheckpoint = serde_json::from_slice(&cp_bytes).map_err(|e| {
        PruningError::AtomicRecoveryFailed(format!("corrupted recovery_checkpoint.json: {e}"))
    })?;

    let manifest_final = dir.join("snapshot_manifest.json");
    if manifest_final.exists() {
        let manifest_bytes = fs::read(&manifest_final)?;
        let manifest: SnapshotManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
            PruningError::AtomicRecoveryFailed(format!("corrupted snapshot_manifest.json: {e}"))
        })?;
        let compact = serde_json::to_vec(&manifest)?;
        let actual_hash = sha3_256_hex(&compact);
        if actual_hash != cp.manifest_sha3_256_hex {
            return Err(PruningError::AtomicRecoveryFailed(format!(
                "manifest hash mismatch during recovery: expected {}, got {}",
                cp.manifest_sha3_256_hex, actual_hash
            )));
        }
    }

    Ok(Some(cp))
}

fn write_and_sync(path: &Path, data: &[u8]) -> Result<(), PruningError> {
    let mut file = File::create(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// Manages reorg undo frames while respecting `MAX_REORG_DEPTH`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReorgRecovery {
    pub tip_height: u64,
    pub max_undo_depth: u64,
    pub undo_frames: VecDeque<UndoEntry>,
}

impl ReorgRecovery {
    pub fn new(tip_height: u64, max_undo_depth: u64) -> Self {
        Self {
            tip_height,
            max_undo_depth: max_undo_depth.max(MAX_REORG_DEPTH),
            undo_frames: VecDeque::new(),
        }
    }

    pub fn push_undo(&mut self, entry: UndoEntry) {
        self.tip_height = entry.height;
        self.undo_frames.push_back(entry);
        while self.undo_frames.len() as u64 > self.max_undo_depth {
            self.undo_frames.pop_front();
        }
    }

    pub fn earliest_undo_height(&self) -> Option<u64> {
        self.undo_frames.front().map(|e| e.height)
    }

    pub fn can_rollback_to(&self, target_height: u64) -> bool {
        if target_height == self.tip_height {
            return true;
        }
        if target_height > self.tip_height {
            return false;
        }
        if self.tip_height.saturating_sub(target_height) > MAX_REORG_DEPTH {
            return false;
        }
        match self.earliest_undo_height() {
            Some(min_h) => target_height + 1 >= min_h,
            None => false,
        }
    }

    /// Prunes undo entries strictly below `safe_prune_below_height`, preserving `MAX_REORG_DEPTH`.
    pub fn prune_below(&mut self, safe_prune_below_height: u64) -> usize {
        let hard_guard = self.tip_height.saturating_sub(MAX_REORG_DEPTH);
        let effective_cutoff = safe_prune_below_height.min(hard_guard);
        let mut removed = 0usize;
        while let Some(front) = self.undo_frames.front() {
            if front.height < effective_cutoff {
                self.undo_frames.pop_front();
                removed += 1;
            } else {
                break;
            }
        }
        removed
    }

    /// Applies rollback on a `TaktStateTree` down to `target_height`.
    pub fn rollback_state_tree(
        &mut self,
        tree: &mut TaktStateTree,
        target_height: u64,
    ) -> Result<(), PruningError> {
        if !self.can_rollback_to(target_height) {
            return Err(PruningError::ReorgRecoveryFailed(format!(
                "cannot rollback from {} to {}: outside retained undo window",
                self.tip_height, target_height
            )));
        }
        if !tree.can_rollback_to(target_height) {
            return Err(PruningError::ReorgRecoveryFailed(format!(
                "state tree cannot rollback from {} to {}",
                tree.height, target_height
            )));
        }
        tree.rollback_to(target_height)?;
        while let Some(back) = self.undo_frames.back() {
            if back.height > target_height {
                self.undo_frames.pop_back();
            } else {
                break;
            }
        }
        self.tip_height = target_height;
        Ok(())
    }
}

/// Plan produced when a pruned/light node needs historical state from an Archive peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveResyncPlan {
    pub requested_height: u64,
    pub earliest_local_height: u64,
    pub recommended_sync_mode: NodeSyncMode,
    pub requires_archive_peer: bool,
    pub reason: String,
}

impl ArchiveResyncPlan {
    pub fn for_missing_height(
        availability: &StateAvailability,
        requested_height: u64,
    ) -> Option<Self> {
        match availability.check_height(requested_height) {
            StateAvailabilityStatus::PrunedNeedsArchiveResync {
                missing_height,
                earliest_local,
            } => Some(Self {
                requested_height: missing_height,
                earliest_local_height: earliest_local,
                recommended_sync_mode: NodeSyncMode::Archive,
                requires_archive_peer: true,
                reason: format!(
                    "height {} is below earliest local height {}; resync from an Archive peer",
                    missing_height, earliest_local
                ),
            }),
            _ => None,
        }
    }
}
