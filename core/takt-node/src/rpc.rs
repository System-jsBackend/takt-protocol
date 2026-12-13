use crate::NodeShared;
use axum::extract::State;
use axum::http::Method;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use takt_core::SignedTransaction;
use tower_http::cors::{Any, CorsLayer};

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
    let cors = CorsLayer::new()
        .allow_origin(Any)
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
    Json(req): Json<JsonRpcRequest>,
) -> Json<JsonRpcResponse> {
    let id = req.id.unwrap_or(Value::Null);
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

async fn dispatch_method(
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
            list.sort_by(|a, b| b.opened_height.cmp(&a.opened_height));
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
        _ => Err(format!("unknown RPC method: {method}")),
    }
}
