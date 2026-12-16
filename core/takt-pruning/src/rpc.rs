use crate::error::PruningError;
use crate::policy::{DiskUsageStats, PruningPolicy, StateAvailability, MAX_REORG_DEPTH};
use crate::recovery::RecoveryCheckpoint;
use crate::snapshot::{SnapshotChunk, SnapshotManifest, SnapshotVerifier, StateSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use takt_core::core2::NetworkContext;

pub const SNAPSHOT_TRUST_NOTICE: &str =
    "A valid snapshot hash alone does NOT prove historical transaction validity. Trustless pruning requires Phase 5 recursive validity proofs.";

/// Read-only context passed to `dispatch_pruning_rpc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruningRpcContext {
    pub policy: PruningPolicy,
    pub availability: StateAvailability,
    pub disk_usage: DiskUsageStats,
    pub manifest: Option<SnapshotManifest>,
    pub chunks: Vec<SnapshotChunk>,
    pub recovery_checkpoint: Option<RecoveryCheckpoint>,
    pub expected_context: Option<NetworkContext>,
}

/// Read-only JSON-RPC dispatcher for Phase 6 pruning & snapshot inspection.
///
/// Any external RPC mutation or delete attempt is explicitly rejected.
pub fn dispatch_pruning_rpc(
    method: &str,
    params: &Value,
    ctx: &PruningRpcContext,
) -> Result<Value, PruningError> {
    if is_mutation_or_delete_method(method) {
        return Err(PruningError::RpcMutationRejected(method.to_string()));
    }

    match method {
        "takt_getSnapshotInfo" => {
            if let Some(m) = &ctx.manifest {
                Ok(json!({
                    "available": true,
                    "chainId": m.chain_id,
                    "height": m.height,
                    "tipHash": m.tip_hash,
                    "snapshotHashHex": m.snapshot_hash_hex,
                    "stateRoot": m.state_root,
                    "smtRootV2": m.smt_root_v2,
                    "stateRootV2": m.state_root_v2,
                    "totalBytes": m.total_bytes,
                    "chunkCount": m.chunk_hashes.len(),
                    "trustNotice": SNAPSHOT_TRUST_NOTICE,
                }))
            } else {
                Ok(json!({
                    "available": false,
                    "trustNotice": SNAPSHOT_TRUST_NOTICE,
                }))
            }
        }
        "takt_getSnapshotManifest" => {
            let m = ctx
                .manifest
                .as_ref()
                .ok_or_else(|| PruningError::StateUnavailable {
                    height: ctx.availability.tip_height,
                    reason: "no snapshot manifest available".to_string(),
                })?;
            Ok(serde_json::to_value(m)?)
        }
        "takt_getSnapshotChunk" => {
            let index = extract_chunk_index(params)?;
            let chunk = ctx
                .chunks
                .iter()
                .find(|c| c.chunk_index == index)
                .ok_or_else(|| PruningError::ChunkVerificationFailed {
                    index,
                    reason: "requested chunk index not found".to_string(),
                })?;
            Ok(serde_json::to_value(chunk)?)
        }
        "takt_verifySnapshot" => {
            if let Some(snap_val) = params.get("snapshot") {
                let snap: StateSnapshot = serde_json::from_value(snap_val.clone())?;
                let report =
                    SnapshotVerifier::verify_snapshot(&snap, ctx.expected_context.as_ref(), None)?;
                return Ok(json!({
                    "verified": true,
                    "height": snap.height,
                    "stateRootV2": snap.state_root_v2,
                    "conservation": report,
                    "trustNotice": SNAPSHOT_TRUST_NOTICE,
                }));
            }

            let manifest = ctx
                .manifest
                .as_ref()
                .ok_or_else(|| PruningError::StateUnavailable {
                    height: ctx.availability.tip_height,
                    reason: "no snapshot manifest available to verify".to_string(),
                })?;
            let snap = SnapshotVerifier::verify_manifest_and_chunks(
                manifest,
                &ctx.chunks,
                ctx.expected_context.as_ref(),
                None,
            )?;
            let report = snap.conservation_report()?;
            Ok(json!({
                "verified": true,
                "height": snap.height,
                "snapshotHashHex": manifest.snapshot_hash_hex,
                "stateRootV2": snap.state_root_v2,
                "conservation": report,
                "trustNotice": SNAPSHOT_TRUST_NOTICE,
            }))
        }
        "takt_getPruningStatus" => Ok(json!({
            "policy": ctx.policy,
            "availability": ctx.availability,
            "diskUsage": ctx.disk_usage,
            "maxReorgDepth": MAX_REORG_DEPTH,
            "autoDeleteDaysRulePresent": false,
        })),
        "takt_getRecoveryStatus" => Ok(json!({
            "checkpoint": ctx.recovery_checkpoint,
            "syncMode": ctx.availability.sync_mode,
            "tipHeight": ctx.availability.tip_height,
            "undoMinHeight": ctx.availability.undo_min_height,
        })),
        _ => Err(PruningError::UnknownRpcMethod(method.to_string())),
    }
}

fn is_mutation_or_delete_method(method: &str) -> bool {
    let lower = method.to_ascii_lowercase();
    const FORBIDDEN_VERBS: &[&str] = &[
        "prune", "delete", "remove", "drop", "clear", "reset", "set", "update", "write", "commit",
        "restore", "apply", "purge", "truncate", "import", "create", "destroy",
    ];
    FORBIDDEN_VERBS.iter().any(|verb| lower.contains(verb))
}

fn extract_chunk_index(params: &Value) -> Result<usize, PruningError> {
    if let Some(idx) = params.get("chunkIndex").and_then(|v| v.as_u64()) {
        return Ok(idx as usize);
    }
    if let Some(arr) = params.as_array() {
        if let Some(idx) = arr.first().and_then(|v| v.as_u64()) {
            return Ok(idx as usize);
        }
    }
    Err(PruningError::InvalidRpcParams(
        "expected {\"chunkIndex\": <usize>} or [<usize>]".to_string(),
    ))
}
