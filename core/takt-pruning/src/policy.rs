use crate::error::PruningError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use takt_core::core2::NodeSyncMode;

/// Matches `takt-node::MAX_REORG_DEPTH` so pruning never compromises L1 fork-choice rollback safety.
pub const MAX_REORG_DEPTH: u64 = 20_000;
pub const DEFAULT_DIFFICULTY_HISTORY_WINDOW: usize = 128;

/// Node pruning & retention policy.
///
/// Safety invariants:
/// - `pruning_enabled` is `false` by default.
/// - `MAX_REORG_DEPTH` (20,000 blocks) is always respected for blocks and undo frames.
/// - There is NO 7-day (or any wall-clock) auto-delete rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PruningPolicy {
    pub sync_mode: NodeSyncMode,
    pub pruning_enabled: bool,
    pub retain_blocks_depth: u64,
    pub retain_undo_depth: u64,
    pub retain_difficulty_history: usize,
    /// Must always remain `None`; wall-clock / 7-day auto-delete is explicitly prohibited.
    pub auto_delete_after_days: Option<u64>,
}

impl Default for PruningPolicy {
    fn default() -> Self {
        Self {
            sync_mode: NodeSyncMode::Full,
            pruning_enabled: false,
            retain_blocks_depth: MAX_REORG_DEPTH,
            retain_undo_depth: MAX_REORG_DEPTH,
            retain_difficulty_history: DEFAULT_DIFFICULTY_HISTORY_WINDOW,
            auto_delete_after_days: None,
        }
    }
}

impl PruningPolicy {
    pub fn pruned_default() -> Self {
        Self {
            sync_mode: NodeSyncMode::Pruned,
            pruning_enabled: true,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<(), PruningError> {
        if self.auto_delete_after_days.is_some() {
            return Err(PruningError::PolicyViolation(
                "time-based / 7-day auto-delete rule is forbidden; retention is strictly height-based"
                    .to_string(),
            ));
        }
        if self.pruning_enabled && self.retain_blocks_depth < MAX_REORG_DEPTH {
            return Err(PruningError::PolicyViolation(format!(
                "retain_blocks_depth ({}) cannot be less than MAX_REORG_DEPTH ({})",
                self.retain_blocks_depth, MAX_REORG_DEPTH
            )));
        }
        if self.pruning_enabled && self.retain_undo_depth < MAX_REORG_DEPTH {
            return Err(PruningError::PolicyViolation(format!(
                "retain_undo_depth ({}) cannot be less than MAX_REORG_DEPTH ({})",
                self.retain_undo_depth, MAX_REORG_DEPTH
            )));
        }
        if self.retain_difficulty_history == 0 {
            return Err(PruningError::PolicyViolation(
                "retain_difficulty_history must be > 0 for LWMA/MTP continuity".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns the exclusive upper height below which historical blocks/undo may be pruned,
    /// or `None` if pruning is disabled or the sync mode retains full history.
    pub fn safe_prune_below_height(&self, tip_height: u64) -> Result<Option<u64>, PruningError> {
        self.validate()?;
        if !self.pruning_enabled
            || matches!(self.sync_mode, NodeSyncMode::Archive | NodeSyncMode::Full)
        {
            return Ok(None);
        }
        let guard = self
            .retain_blocks_depth
            .max(self.retain_undo_depth)
            .max(MAX_REORG_DEPTH);
        let cutoff = tip_height.saturating_sub(guard);
        if cutoff == 0 {
            Ok(None)
        } else {
            Ok(Some(cutoff))
        }
    }

    /// Performs a non-destructive dry-run pruning analysis on a node data directory.
    pub fn dry_run_on_dir(
        &self,
        root: &Path,
        tip_height: u64,
    ) -> Result<DryRunPruningReport, PruningError> {
        let cutoff = self.safe_prune_below_height(tip_height)?;
        let disk = DiskUsageStats::measure_dir(root)?;

        let mut prunable_block_files = 0usize;
        let mut prunable_undo_files = 0usize;
        let mut reclaimable_bytes = 0u64;

        if let Some(prune_below) = cutoff {
            let (b_cnt, b_bytes) = scan_prunable_height_files(&root.join("blocks"), prune_below)?;
            let (u_cnt, u_bytes) = scan_prunable_height_files(&root.join("undo"), prune_below)?;
            prunable_block_files = b_cnt;
            prunable_undo_files = u_cnt;
            reclaimable_bytes = b_bytes.saturating_add(u_bytes);
        }

        let mut warnings = Vec::new();
        if !self.pruning_enabled {
            warnings
                .push("pruning_enabled is false; dry-run reports 0 reclaimable bytes".to_string());
        }
        if matches!(self.sync_mode, NodeSyncMode::Pruned | NodeSyncMode::Light) {
            warnings.push(
                "Historical queries below safe_prune_below_height require Archive resync."
                    .to_string(),
            );
        }

        Ok(DryRunPruningReport {
            pruning_enabled: self.pruning_enabled,
            sync_mode: self.sync_mode,
            tip_height,
            safe_prune_below_height: cutoff,
            estimated_remaining_bytes: disk.total_bytes.saturating_sub(reclaimable_bytes),
            current_disk_usage: disk,
            prunable_block_files,
            prunable_undo_files,
            estimated_reclaimable_bytes: reclaimable_bytes,
            retained_reorg_depth: self.retain_blocks_depth.max(MAX_REORG_DEPTH),
            auto_delete_days_rule_present: false,
            warnings,
        })
    }
}

/// Measured disk usage breakdown across node storage subdirectories.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiskUsageStats {
    pub blocks_bytes: u64,
    pub state_bytes: u64,
    pub undo_bytes: u64,
    pub snapshots_bytes: u64,
    pub backups_bytes: u64,
    pub other_bytes: u64,
    pub total_bytes: u64,
    pub file_count: usize,
}

impl DiskUsageStats {
    pub fn measure_dir(root: &Path) -> Result<Self, PruningError> {
        let mut stats = Self::default();
        if !root.exists() {
            return Ok(stats);
        }
        stats.blocks_bytes = dir_bytes(&root.join("blocks"), &mut stats.file_count)?;
        stats.state_bytes = dir_bytes(&root.join("state"), &mut stats.file_count)?;
        stats.undo_bytes = dir_bytes(&root.join("undo"), &mut stats.file_count)?;
        stats.snapshots_bytes = dir_bytes(&root.join("snapshots"), &mut stats.file_count)?;
        stats.backups_bytes = dir_bytes(&root.join("backups"), &mut stats.file_count)?;

        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_file() {
                stats.file_count += 1;
                stats.other_bytes = stats.other_bytes.saturating_add(meta.len());
            }
        }

        stats.total_bytes = stats
            .blocks_bytes
            .saturating_add(stats.state_bytes)
            .saturating_add(stats.undo_bytes)
            .saturating_add(stats.snapshots_bytes)
            .saturating_add(stats.backups_bytes)
            .saturating_add(stats.other_bytes);
        Ok(stats)
    }
}

/// Non-destructive dry-run pruning report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DryRunPruningReport {
    pub pruning_enabled: bool,
    pub sync_mode: NodeSyncMode,
    pub tip_height: u64,
    pub safe_prune_below_height: Option<u64>,
    pub current_disk_usage: DiskUsageStats,
    pub prunable_block_files: usize,
    pub prunable_undo_files: usize,
    pub estimated_reclaimable_bytes: u64,
    pub estimated_remaining_bytes: u64,
    pub retained_reorg_depth: u64,
    pub auto_delete_days_rule_present: bool,
    pub warnings: Vec<String>,
}

/// Availability status for querying historical state at a given height.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum StateAvailabilityStatus {
    AvailableLocally,
    AvailableViaSnapshot {
        snapshot_height: u64,
    },
    PrunedNeedsArchiveResync {
        missing_height: u64,
        earliest_local: u64,
    },
    FutureHeight {
        tip_height: u64,
    },
}

/// Tracks which historical heights are locally available vs pruned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StateAvailability {
    pub sync_mode: NodeSyncMode,
    pub earliest_available_height: u64,
    pub tip_height: u64,
    pub latest_snapshot_height: Option<u64>,
    pub undo_min_height: u64,
}

impl StateAvailability {
    pub fn check_height(&self, height: u64) -> StateAvailabilityStatus {
        if height > self.tip_height {
            return StateAvailabilityStatus::FutureHeight {
                tip_height: self.tip_height,
            };
        }
        if height >= self.earliest_available_height {
            return StateAvailabilityStatus::AvailableLocally;
        }
        if let Some(snap_h) = self.latest_snapshot_height {
            if height == snap_h {
                return StateAvailabilityStatus::AvailableViaSnapshot {
                    snapshot_height: snap_h,
                };
            }
        }
        StateAvailabilityStatus::PrunedNeedsArchiveResync {
            missing_height: height,
            earliest_local: self.earliest_available_height,
        }
    }

    pub fn require_height(&self, height: u64) -> Result<(), PruningError> {
        match self.check_height(height) {
            StateAvailabilityStatus::AvailableLocally
            | StateAvailabilityStatus::AvailableViaSnapshot { .. } => Ok(()),
            StateAvailabilityStatus::PrunedNeedsArchiveResync {
                missing_height,
                earliest_local,
            } => Err(PruningError::StateUnavailable {
                height: missing_height,
                reason: format!(
                    "height {} was pruned (earliest local: {}); archive resync required",
                    missing_height, earliest_local
                ),
            }),
            StateAvailabilityStatus::FutureHeight { tip_height } => {
                Err(PruningError::StateUnavailable {
                    height,
                    reason: format!("height {} exceeds local tip {}", height, tip_height),
                })
            }
        }
    }
}

fn dir_bytes(dir: &Path, file_count: &mut usize) -> Result<u64, PruningError> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut total = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            *file_count += 1;
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_bytes(&entry.path(), file_count)?);
        }
    }
    Ok(total)
}

fn scan_prunable_height_files(dir: &Path, prune_below: u64) -> Result<(usize, u64), PruningError> {
    if !dir.exists() {
        return Ok((0, 0));
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if !meta.is_file() {
            continue;
        }
        if let Some(h) = parse_height_from_filename(&entry.file_name().to_string_lossy()) {
            if h < prune_below {
                count += 1;
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    Ok((count, bytes))
}

fn parse_height_from_filename(name: &str) -> Option<u64> {
    let stem = name.split('.').next()?;
    let digits: String = stem
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}
