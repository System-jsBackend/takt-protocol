use crate::NodeShared;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use takt_core::{derive_address_from_pubkey, verify_signature, SignedTransaction, TxPayload};
use tower_http::cors::{Any, CorsLayer};

/// Bu metodlar yalnizca loopback/yonetici tarafindan cagrilmalidir. `TAKT_RPC_ADMIN_TOKEN`
/// ortam degiskeni tanimliysa `X-Takt-Admin-Token` basligi zorunlu olur.
const ADMIN_METHODS: [&str; 2] = ["takt_submitBlock", "takt_faucet"];

fn admin_token() -> Option<String> {
    std::env::var("TAKT_RPC_ADMIN_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

pub fn build_router(shared: Arc<NodeShared>) -> Router {
    // CORS: varsayilan "*" (halka acik explorer), `TAKT_RPC_ALLOW_ORIGIN` ile daraltilabilir.
    let allow_origin = std::env::var("TAKT_RPC_ALLOW_ORIGIN").unwrap_or_else(|_| "*".to_string());
    let cors = if allow_origin.trim() == "*" {
        CorsLayer::new().allow_origin(Any)
    } else {
        match HeaderValue::from_str(allow_origin.trim()) {
            Ok(origin) => CorsLayer::new().allow_origin(origin),
            Err(_) => CorsLayer::new().allow_origin(Any),
        }
    }
    .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
    .allow_headers(Any);

    Router::new()
        .route("/health", get(health_handler))
        .route("/rpc", post(rpc_handler))
        .with_state(shared)
        .layer(cors)
}

async fn health_handler(State(shared): State<Arc<NodeShared>>) -> Json<Value> {
    let info = shared.chain_info().await;
    Json(info)
}

async fn rpc_handler(
    State(shared): State<Arc<NodeShared>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    let id = req.id.unwrap_or(Value::Null);

    if ADMIN_METHODS.contains(&req.method.as_str()) {
        if let Some(required) = admin_token() {
            let provided = headers
                .get("x-takt-admin-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if provided != required {
                return Json(JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32001,
                        message: "admin token required for this method".to_string(),
                    }),
                });
            }
        }
    }

    match dispatch_method(&shared, &req.method, req.params).await {
        Ok(res) => Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(res),
            error: None,
        }),
        Err(msg) => Json(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32000,
                message: msg,
            }),
        }),
    }
}

pub async fn dispatch_method(
    shared: &Arc<NodeShared>,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    match method {
        "takt_chainInfo" => Ok(shared.chain_info().await),
        "takt_getBalance" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?;
            let st = shared.chain.lock().await;
            let bal = st.state.get_balance(addr);
            Ok(json!({ "address": addr, "balancePulse": bal.to_string() }))
        }
        "takt_getNonce" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?;
            let st = shared.chain.lock().await;
            let nonce = st.state.get_nonce(addr);
            let pending = shared.pending_nonce_for(addr).await;
            Ok(json!({
                "address": addr,
                "confirmedNonce": nonce.to_string(),
                "nextNonce": pending.max(nonce).to_string()
            }))
        }
        "takt_getChannel" => {
            let cid = params
                .get("channelId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'channelId'".to_string())?;
            let clean = cid.strip_prefix("0x").unwrap_or(cid);
            let st = shared.chain.lock().await;
            Ok(serde_json::to_value(st.state.channels.get(clean)).unwrap_or(Value::Null))
        }
        "takt_listChannels" => {
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .min(100) as usize;
            let st = shared.chain.lock().await;
            let mut list: Vec<_> = st.state.channels.values().cloned().collect();
            list.sort_by_key(|a| std::cmp::Reverse(a.opened_height));
            list.truncate(limit);
            Ok(json!({ "channels": list }))
        }
        "takt_listBlocks" => {
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(15)
                .min(100) as usize;
            let st = shared.chain.lock().await;
            let blocks = st.recent_blocks(limit);
            Ok(json!({ "blocks": blocks }))
        }
        "takt_getBlock" => {
            let height = params
                .get("height")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "missing 'height'".to_string())?;
            let st = shared.chain.lock().await;
            Ok(serde_json::to_value(st.get_block(height)).unwrap_or(Value::Null))
        }
        "takt_getTx" => {
            let raw_hash = params
                .get("txHash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'txHash'".to_string())?;
            let clean = raw_hash
                .trim()
                .strip_prefix("0x")
                .unwrap_or(raw_hash.trim())
                .to_lowercase();
            if clean.len() != 64 || hex::decode(&clean).is_err() {
                return Err("invalid 'txHash': expected 64 hex chars".into());
            }

            {
                let mp = shared.mempool.lock().await;
                for tx in mp.iter() {
                    if tx.tx_hash().ok().map(hex::encode).as_deref() == Some(clean.as_str()) {
                        return Ok(json!({
                            "found": true,
                            "confirmed": false,
                            "blockHeight": Value::Null,
                            "confirmations": 0,
                            "timestamp": Value::Null,
                            "txHash": clean,
                            "tx": tx,
                        }));
                    }
                }
            }

            let st = shared.chain.lock().await;
            if st.has_any_blocks() {
                let tip = st.state.height;
                for h in (0..=tip).rev() {
                    if let Some(block) = st.get_block(h) {
                        for tx in &block.txs {
                            if tx.tx_hash().ok().map(hex::encode).as_deref() == Some(clean.as_str())
                            {
                                return Ok(json!({
                                    "found": true,
                                    "confirmed": true,
                                    "blockHeight": h,
                                    "confirmations": tip - h + 1,
                                    "timestamp": block.header.timestamp,
                                    "txHash": clean,
                                    "tx": tx,
                                }));
                            }
                        }
                    }
                }
            }

            Ok(json!({
                "found": false,
                "txHash": clean,
            }))
        }
        "takt_listAddressTxs" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?
                .trim();
            let limit = params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(30)
                .clamp(1, 100) as usize;

            let mut out: Vec<Value> = Vec::new();
            let mempool_snapshot = {
                let mp = shared.mempool.lock().await;
                mp.clone()
            };

            let tx_direction = |tx: &SignedTransaction| -> Option<&'static str> {
                match &tx.payload {
                    TxPayload::Transfer {
                        sender, recipient, ..
                    }
                    | TxPayload::OpenChannel {
                        sender, recipient, ..
                    } => {
                        let is_s = sender == addr;
                        let is_r = recipient == addr;
                        match (is_s, is_r) {
                            (true, true) => Some("self"),
                            (true, false) => Some("out"),
                            (false, true) => Some("in"),
                            (false, false) => None,
                        }
                    }
                    TxPayload::CloseChannel { .. } | TxPayload::RefundChannel { .. } => {
                        let signer = hex::decode(&tx.public_key_hex)
                            .ok()
                            .and_then(|pk| derive_address_from_pubkey(&pk).ok());
                        if signer.as_deref() == Some(addr) {
                            Some("out")
                        } else {
                            None
                        }
                    }
                }
            };

            for tx in mempool_snapshot.iter().rev() {
                if out.len() >= limit {
                    break;
                }
                if let Some(dir) = tx_direction(tx) {
                    let tx_hash = tx.tx_hash().ok().map(hex::encode).unwrap_or_default();
                    out.push(json!({
                        "txHash": tx_hash,
                        "confirmed": false,
                        "blockHeight": Value::Null,
                        "timestamp": Value::Null,
                        "chainId": tx.chain_id,
                        "nonce": tx.nonce,
                        "direction": dir,
                        "payload": tx.payload,
                    }));
                }
            }

            let st = shared.chain.lock().await;
            if st.has_any_blocks() && out.len() < limit {
                let tip = st.state.height;
                for h in (0..=tip).rev() {
                    if out.len() >= limit {
                        break;
                    }
                    if let Some(block) = st.get_block(h) {
                        for tx in block.txs.iter().rev() {
                            if out.len() >= limit {
                                break;
                            }
                            if let Some(dir) = tx_direction(tx) {
                                let tx_hash =
                                    tx.tx_hash().ok().map(hex::encode).unwrap_or_default();
                                out.push(json!({
                                    "txHash": tx_hash,
                                    "confirmed": true,
                                    "blockHeight": h,
                                    "timestamp": block.header.timestamp,
                                    "chainId": tx.chain_id,
                                    "nonce": tx.nonce,
                                    "direction": dir,
                                    "payload": tx.payload,
                                }));
                            }
                        }
                    }
                }
            }

            Ok(json!({
                "address": addr,
                "txs": out,
            }))
        }
        "takt_verifyMessage" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?
                .trim();
            let msg_hex = params
                .get("messageHex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'messageHex'".to_string())?;
            let pk_hex = params
                .get("publicKeyHex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'publicKeyHex'".to_string())?;
            let sig_hex = params
                .get("signatureHex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'signatureHex'".to_string())?;

            let msg = hex::decode(msg_hex.trim().strip_prefix("0x").unwrap_or(msg_hex.trim()))
                .map_err(|e| format!("invalid messageHex: {e}"))?;
            let pk = hex::decode(pk_hex.trim().strip_prefix("0x").unwrap_or(pk_hex.trim()))
                .map_err(|e| format!("invalid publicKeyHex: {e}"))?;
            let sig = hex::decode(sig_hex.trim().strip_prefix("0x").unwrap_or(sig_hex.trim()))
                .map_err(|e| format!("invalid signatureHex: {e}"))?;

            let derived = derive_address_from_pubkey(&pk).ok();
            let valid = derived.as_deref() == Some(addr) && verify_signature(&msg, &sig, &pk);
            Ok(json!({
                "valid": valid,
                "address": addr,
            }))
        }
        "takt_submitTx" => {
            let tx: SignedTransaction = if let Some(tx_val) = params.get("tx") {
                serde_json::from_value(tx_val.clone()).map_err(|e| e.to_string())?
            } else {
                serde_json::from_value(params).map_err(|e| e.to_string())?
            };
            let tx_hash = shared.submit_tx(tx, true).await?;
            Ok(json!({ "txHash": tx_hash, "status": "MEMPOOL" }))
        }
        "takt_faucet" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?;
            let amount_pulse = params
                .get("amountPulse")
                .and_then(|v| v.as_str())
                .and_then(|s| s.parse::<u128>().ok())
                .unwrap_or(10_000_000_000_000); // default 10 TAKT
            let res = shared.send_faucet(addr, amount_pulse).await?;
            Ok(res)
        }
        "takt_getBlockTemplate" => {
            {
                let st = shared.chain.lock().await;
                if !st.has_any_blocks() {
                    return Err(
                        "chain not synced yet: refusing to build a block template".to_string()
                    );
                }
            }
            let miner_addr = params
                .get("minerAddress")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| shared.miner_address.clone());
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            let mempool = shared.mempool.lock().await.clone();
            let st = shared.chain.lock().await;
            let (block, _) = st
                .state
                .build_candidate_block(&miner_addr, mempool, now)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(block).map_err(|e| e.to_string())?)
        }
        "takt_submitBlock" => {
            let block: takt_core::Block =
                serde_json::from_value(params).map_err(|e| e.to_string())?;
            let ok = shared.accept_block_from_peer(block.clone()).await?;
            if !ok {
                return Err("block rejected or stale".into());
            }
            Ok(json!({ "accepted": true, "height": block.header.height, "hash": block.hash }))
        }
        "takt_getStateRootV2" => {
            let st = shared.chain.lock().await;
            Ok(json!({
                "experimental": true,
                "consensusActive": false,
                "height": st.state.height,
                "tipHash": st.state.tip_hash,
                "legacyStateRoot": st.state.compute_state_root(),
                "smtRootV2": st.state_tree_v2.smt_root_hex(),
                "stateRootV2": st.state_tree_v2.state_root_v2_hex(),
                "totalMintedPulse": st.state.total_minted_pulse.to_string(),
                "totalBurnedPulse": st.state.total_burned_pulse.to_string(),
                "trustWarning": takt_state_tree::UNTRUSTED_PROOF_SERVER_WARNING,
            }))
        }
        "takt_getAccountProof" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?
                .trim();
            let st = shared.chain.lock().await;
            let acct = st.state.accounts.get(addr);
            let proof = st
                .state_tree_v2
                .get_account_proof(addr, acct)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(proof).map_err(|e| e.to_string())?)
        }
        "takt_verifyAccountProof" => {
            let addr = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'address'".to_string())?
                .trim();
            let bal_str = params
                .get("balancePulse")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'balancePulse' decimal string".to_string())?;
            let balance_pulse = bal_str
                .trim()
                .parse::<u128>()
                .map_err(|e| format!("invalid 'balancePulse': {e}"))?;
            let nonce = match params.get("nonce") {
                Some(Value::Number(n)) => n
                    .as_u64()
                    .ok_or_else(|| "invalid numeric 'nonce'".to_string())?,
                Some(Value::String(s)) => s
                    .trim()
                    .parse::<u64>()
                    .map_err(|e| format!("invalid 'nonce': {e}"))?,
                _ => return Err("missing 'nonce'".to_string()),
            };
            let expected_exists = params.get("exists").and_then(|v| v.as_bool());
            let proof_hex = params
                .get("proofHex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing 'proofHex'".to_string())?;
            let clean_proof = proof_hex
                .trim()
                .strip_prefix("0x")
                .unwrap_or(proof_hex.trim());
            let proof_bytes =
                hex::decode(clean_proof).map_err(|e| format!("invalid 'proofHex': {e}"))?;

            let valid = if let Some(state_root_hex) =
                params.get("stateRootV2").and_then(|v| v.as_str())
            {
                let trusted_state_root =
                    takt_state_tree::decode_hex_32(state_root_hex).map_err(|e| e.to_string())?;
                let smt_root_hex = params
                    .get("smtRootV2")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        "missing 'smtRootV2' when verifying against 'stateRootV2'".to_string()
                    })?;
                let claimed_smt_root =
                    takt_state_tree::decode_hex_32(smt_root_hex).map_err(|e| e.to_string())?;
                let minted_pulse = params
                    .get("totalMintedPulse")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        "missing 'totalMintedPulse' when verifying against 'stateRootV2'"
                            .to_string()
                    })?
                    .trim()
                    .parse::<u128>()
                    .map_err(|e| format!("invalid 'totalMintedPulse': {e}"))?;
                let burned_pulse = params
                    .get("totalBurnedPulse")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        "missing 'totalBurnedPulse' when verifying against 'stateRootV2'"
                            .to_string()
                    })?
                    .trim()
                    .parse::<u128>()
                    .map_err(|e| format!("invalid 'totalBurnedPulse': {e}"))?;

                takt_state_tree::verify_account_proof_against_state_root_v2(
                    addr,
                    balance_pulse,
                    nonce,
                    expected_exists,
                    &proof_bytes,
                    &claimed_smt_root,
                    minted_pulse,
                    burned_pulse,
                    &trusted_state_root,
                )
                .map_err(|e| e.to_string())?
            } else if let Some(smt_root_hex) = params.get("smtRootV2").and_then(|v| v.as_str()) {
                let trusted_smt_root =
                    takt_state_tree::decode_hex_32(smt_root_hex).map_err(|e| e.to_string())?;
                takt_state_tree::verify_account_proof_against_smt_root(
                    addr,
                    balance_pulse,
                    nonce,
                    expected_exists,
                    &proof_bytes,
                    &trusted_smt_root,
                )
                .map_err(|e| e.to_string())?
            } else {
                return Err(
                    "missing 'smtRootV2' or 'stateRootV2': verifier must supply a trusted root"
                        .to_string(),
                );
            };

            Ok(json!({
                "experimental": true,
                "valid": valid,
                "address": addr,
                "exists": expected_exists.unwrap_or(balance_pulse > 0 || nonce > 0),
                "trustWarning": takt_state_tree::UNTRUSTED_PROOF_SERVER_WARNING,
            }))
        }
        #[cfg(feature = "testnet-experimental-rpc")]
        m if m.starts_with("takt30_") => {
            if !shared.experimental_core2_rpc {
                return Err(format!(
                    "experimental Core 2.0 RPC '{m}' is disabled (requires --experimental-core2-rpc on non-mainnet)"
                ));
            }
            let st = shared.chain.lock().await;
            if st.state.chain_id == takt_core::MAINNET_CHAIN_ID {
                return Err(
                    "experimental TAKT-30 RPCs are strictly forbidden on Mainnet".to_string(),
                );
            }
            drop(st);
            let reg_guard = shared.asset_registry.lock().await;
            let reg = reg_guard
                .as_ref()
                .ok_or_else(|| "TAKT-30 registry not initialized".to_string())?;
            takt_assets::dispatch_takt30_rpc(m, &params, reg).map_err(|e| e.to_string())
        }
        #[cfg(feature = "testnet-experimental-rpc")]
        m if matches!(
            m,
            "takt_getSnapshotInfo"
                | "takt_getSnapshotManifest"
                | "takt_getSnapshotChunk"
                | "takt_verifySnapshot"
                | "takt_getPruningStatus"
                | "takt_getRecoveryStatus"
        ) =>
        {
            if !shared.experimental_core2_rpc {
                return Err(format!(
                    "experimental Core 2.0 RPC '{m}' is disabled (requires --experimental-core2-rpc on non-mainnet)"
                ));
            }
            let st = shared.chain.lock().await;
            if st.state.chain_id == takt_core::MAINNET_CHAIN_ID {
                return Err(
                    "experimental pruning/snapshot RPCs are disabled on Mainnet".to_string()
                );
            }
            let ctx = build_pruning_rpc_context(&shared.data_dir, &st);
            takt_pruning::dispatch_pruning_rpc(m, &params, &ctx).map_err(|e| e.to_string())
        }
        _ => Err(format!("unknown RPC method: {method}")),
    }
}

#[cfg(feature = "testnet-experimental-rpc")]
fn build_pruning_rpc_context(
    data_dir: &str,
    st: &crate::PersistentChain,
) -> takt_pruning::PruningRpcContext {
    use takt_pruning::{
        DiskUsageStats, PruningPolicy, PruningRpcContext, StateAvailability, StateSnapshot,
    };
    let genesis_hash = st
        .get_block(0)
        .map(|b| b.hash)
        .unwrap_or_else(|| "00".repeat(32));
    let policy = PruningPolicy::default();
    let snap = StateSnapshot::from_chain_state(&st.state, &genesis_hash, Vec::new());
    let availability = StateAvailability {
        sync_mode: policy.sync_mode,
        earliest_available_height: 0,
        tip_height: st.state.height,
        latest_snapshot_height: Some(st.state.height),
        undo_min_height: 0,
    };
    let disk_usage =
        DiskUsageStats::measure_dir(std::path::Path::new(data_dir)).unwrap_or_default();
    let (manifest, chunks) = match snap {
        Ok(s) => match s.to_chunks(64 * 1024) {
            Ok((m, c)) => (Some(m), c),
            Err(_) => (None, Vec::new()),
        },
        Err(_) => (None, Vec::new()),
    };
    PruningRpcContext {
        policy,
        availability,
        disk_usage,
        manifest,
        chunks,
        recovery_checkpoint: None,
        expected_context: None,
    }
}
